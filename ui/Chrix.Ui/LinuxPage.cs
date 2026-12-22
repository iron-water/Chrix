// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia.Controls;
using Avalonia.Threading;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    readonly ContentControl linuxSlot = new() { Name = "LinuxApplicationsHost", MinHeight = 140, ClipToBounds = true,
        HorizontalContentAlignment = Avalonia.Layout.HorizontalAlignment.Stretch, VerticalContentAlignment = Avalonia.Layout.VerticalAlignment.Stretch };
    readonly TextBlock linuxState = Text("Select a machine.", "WaylandState"),
        presenterState = Text("No renderer attached.", "WaylandPresenterState");
    readonly CheckBox linuxEnable = new() { Name = "DisplayEnabled", Content = "Enable machine display" },
        linuxClipboard = new() { Name = "DisplayClipboard", Content = "Allow text clipboard" };
    readonly CheckBox audioPlayback = new() { Name = "AudioPlayback", Content = "Machine sound (playback)" },
        audioMicrophone = new() { Name = "AudioMicrophone", Content = "Share host microphone (explicit opt-in)" };
    readonly TextBlock audioState = Text("Select a running machine to control sound.", "AudioState");
    WaylandStatus? lastWayland;
    IChrixWaylandAttachment? linuxAttachment;
    CancellationTokenSource? linuxStop;
    IChrixAudioAttachment? audioAttachment;
    CancellationTokenSource? audioStop;
    string? audioUnavailable;
    Window? containingWindow;
    bool presentationOccluded;

    Control BuildLinux()
    {
        audioPlayback.IsCheckedChanged += (_, _) =>
        {
            // The microphone opt-in is never implied by playback; turning playback off clears it.
            if (audioPlayback.IsChecked != true) audioMicrophone.IsChecked = false;
            UpdateControls();
        };
        var header = Stack(Title("Linux applications"), linuxState, Row(linuxEnable, linuxClipboard,
                Command("ApplyDisplay", "Apply display preferences", ConfigureLinux,
                    () => Editing && Selected != null && Has(MachineCapabilities.Wayland) && host.Wayland != null && lastWayland != null)),
            Row(Command("AttachDisplay", "Attach Linux application view", AttachLinux,
                    () => Editing && Selected?.State == MachineState.Running && host.Wayland != null && lastWayland?.Enabled == true && linuxStop == null && !presentationOccluded),
                Command("DetachDisplay", "Detach", DetachLinux, () => linuxStop != null)), presenterState,
            Row(audioPlayback, audioMicrophone,
                Command("ApplyAudio", "Apply sound preferences", ApplyAudio, () => AudioEditable && audioStop == null)),
            audioState);
        var panel = new DockPanel { LastChildFill = true, Margin = new Avalonia.Thickness(12) };
        DockPanel.SetDock(header, Dock.Top);
        panel.Children.AddRange([header, linuxSlot]);
        return panel;
    }

    /// <summary>Map an embedding host's overlay notification. Focus never crosses an occluded page.</summary>
    public void SetPresentationOccluded(bool occluded)
    {
        Dispatcher.UIThread.VerifyAccess();
        presentationOccluded = occluded;
        UpdatePresentationActivity();
        UpdateControls();
    }

    void TrackPresentationWindow()
    {
        containingWindow = TopLevel.GetTopLevel(this) as Window;
        if (containingWindow is not { } window) return;
        window.Activated += PresentationFocusChanged;
        window.Deactivated += PresentationFocusChanged;
    }

    void UntrackPresentationWindow()
    {
        if (containingWindow is not { } window) return;
        window.Activated -= PresentationFocusChanged;
        window.Deactivated -= PresentationFocusChanged;
        containingWindow = null;
    }

    void PresentationFocusChanged(object? sender, EventArgs e) => UpdatePresentationActivity();

    void UpdatePresentationActivity()
    {
        if (linuxAttachment is not { } attachment) return;
        try { attachment.SetActive(active && attached && CurrentPage == Page.Linux && Selected?.State == MachineState.Running && !presentationOccluded && containingWindow?.IsActive != false); }
        catch (Exception e) when (Recoverable(e)) { DetachLinux(); presenterState.Text = "Renderer lease is no longer valid."; }
    }

    void ConfigureLinux()
    {
        if (Selected is not { Key: var key }) return;
        bool enabled = linuxEnable.IsChecked == true;
        Operate("Display preferences applied.", async (client, rev, token) =>
        {
            var request = new WaylandConfigureParams { Name = key.Name, ExpectedId = key.InstanceId, Enabled = enabled,
                ClipboardText = enabled && linuxClipboard.IsChecked == true };
            var status = Decode<WaylandStatus>(await Mutate(client, WaylandConfigure, request, key, rev, token));
            if (IsCurrent(client, Page.Linux, rev, token)) ApplyWaylandStatus(status, key);
        });
    }

    async Task LoadLinux(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        await LoadAudioAsync(client, machine, rev, token);
        if (!Has(MachineCapabilities.Wayland)) { linuxState.Text = "Wayland capability is unavailable in the daemon."; return; }
        if (machine is not { Key: var key }) { linuxState.Text = "Select a machine to query display status."; return; }
        var status = await Read<WaylandStatus>(client, MachineMethods.WaylandStatus, new WaylandStatusParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
        if (IsCurrent(client, Page.Linux, rev, token)) ApplyWaylandStatus(status, key);
    }

    void ApplyWaylandStatus(WaylandStatus status, ChrixMachineIdentity key)
    {
        if (status.Name != key.Name) throw new System.Text.Json.JsonException("Invalid display status identity.");
        if (lastWayland == null || lastWayland.Enabled != status.Enabled || lastWayland.ClipboardText != status.ClipboardText)
        {
            linuxEnable.IsChecked = status.Enabled;
            linuxClipboard.IsChecked = status.ClipboardText;
        }
        lastWayland = status;
        linuxState.Text = $"Daemon display: {status.State} · clipboard {(status.ClipboardText ? "permitted" : "disabled")}." +
            (host.Wayland == null ? " No P6 renderer was supplied by this host." : "");
        if (!status.Enabled || linuxAttachment?.IsValid == false) DetachLinux();
        UpdateControls();
    }

    void AttachLinux()
    {
        if (host.Wayland is not { } presenter || Selected is not { Key: var key } || connection?.Client is not { } client) return;
        var source = CancellationTokenSource.CreateLinkedTokenSource(context.Token);
        linuxStop = source;
        int rev = revision;
        presenterState.Text = "Acquiring display lease…";
        UpdateControls();
        _ = Attach();
        async Task Attach()
        {
            IChrixWaylandAttachment? candidate = null;
            try
            {
                candidate = await presenter.AttachAsync(key, source.Token);
                if (!ReferenceEquals(linuxStop, source) || !IsCurrent(client, Page.Linux, rev, source.Token)) return;
                if (candidate == null || !candidate.IsValid || candidate.View.Parent != null) throw new InvalidOperationException("Invalid display attachment.");
                linuxAttachment = candidate;
                candidate = null;
                linuxSlot.Content = linuxAttachment.View;
                presenterState.Text = "Renderer attached. Select a Linux window to send input.";
                UpdatePresentationActivity();
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (ReferenceEquals(linuxStop, source)) { DetachLinux(); presenterState.Text = Explain(e); }
            }
            finally
            {
                if (candidate != null) ReleaseLinux(candidate);
                if (!ReferenceEquals(linuxStop, source)) source.Dispose();
                UpdateControls();
            }
        }
    }

    void DetachLinux()
    {
        var source = linuxStop;
        linuxStop = null;
        source?.Cancel();
        if (linuxAttachment is { } existing)
        {
            linuxAttachment = null;
            // Revoke input before unparenting; the compositor owns any pending frame leases.
            ReleaseLinux(existing);
            source?.Dispose();
        }
        linuxSlot.Content = null;
        presenterState.Text = "No renderer attached.";
        UpdateControls();
    }

    static void ReleaseLinux(IChrixWaylandAttachment attachment)
    {
        try { attachment.SetActive(false); }
        catch (Exception e) when (Recoverable(e)) { }
        try { attachment.Dispose(); }
        catch (Exception e) when (Recoverable(e)) { }
    }

    // ---- Sound (standalone Desktop only; a workspace host has host.Audio == null) ----------------

    bool AudioEditable => Editing && Selected is { State: MachineState.Running } && host.Audio != null;

    async Task LoadAudioAsync(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        if (host.Audio is not { } audio)
        {
            audioState.Text = "Sound controls are available only in the standalone Desktop app.";
            return;
        }
        if (machine is not { } row)
        {
            audioState.Text = "Select a running machine to control sound.";
            return;
        }
        if (audioAttachment is { } held && (held.InstanceId != row.Key.InstanceId || !held.IsValid))
        {
            // A revoked lease or a superseded run is reclaimed before any new state is shown.
            StopAudio();
            audioState.Text = "The sound lease for the current run has ended.";
            return;
        }
        if (row.State != MachineState.Running)
        {
            audioState.Text = "Start the machine to control sound.";
            return;
        }
        try
        {
            var status = await audio.StatusAsync(row.Key.InstanceId, token);
            if (IsCurrent(client, Page.Linux, rev, token)) ApplyAudioStatus(status, row.Key);
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (!token.IsCancellationRequested) audioState.Text = ExplainAudio(e);
        }
    }

    void ApplyAudioStatus(ChrixAudioStatus status, ChrixMachineIdentity key)
    {
        if (audioAttachment is { } held && (held.InstanceId != key.InstanceId || !held.IsValid))
        {
            StopAudio();
            audioState.Text = "The sound lease for the current run has ended.";
            return;
        }
        audioState.Text = DescribeAudio(status);
        UpdateControls();
    }

    string DescribeAudio(ChrixAudioStatus status)
    {
        if (host.Audio == null) return "Sound controls are available only in the standalone Desktop app.";
        if (audioAttachment is { } held)
        {
            if (!held.Available || !status.Available)
                return "Host audio device unavailable — the guest is told unavailable." +
                    (string.IsNullOrEmpty(audioUnavailable) ? "" : " " + audioUnavailable);
            string caps = (status.Caps & 2) != 0 ? "playback + microphone" : "playback only";
            string format = status.Rate > 0 ? $" · {status.Rate} Hz / {status.Channels} ch" : "";
            return $"Sound attached ({caps}{format}) · guest {(status.Connected ? "connected" : "waiting")}.";
        }
        return status.Attached ? "A sound lease is already attached to this machine." : "Sound is off for this run.";
    }

    void ApplyAudio()
    {
        if (host.Audio is not { } audio || Selected is not { } row || connection?.Client is not { } client) return;
        if (row.State != MachineState.Running || audioStop != null) return;
        var key = row.Key;
        var source = CancellationTokenSource.CreateLinkedTokenSource(context.Token);
        audioStop = source;
        int rev = revision;
        bool enabled = audioPlayback.IsChecked == true;
        bool capture = enabled && audioMicrophone.IsChecked == true;
        audioUnavailable = null;
        audioState.Text = enabled ? "Applying sound preferences…" : "Turning sound off…";
        UpdateControls();
        _ = Run();
        async Task Run()
        {
            IChrixAudioAttachment? candidate = null;
            try
            {
                var status = await audio.ConfigureAsync(key.InstanceId, enabled, capture, source.Token);
                if (!ReferenceEquals(audioStop, source) || !IsCurrent(client, Page.Linux, rev, source.Token)) return;
                // Configure ends any earlier lease on the broker: start from a clean local state.
                DetachAudio();
                if (!enabled)
                {
                    ApplyAudioStatus(status, key);
                    feedback.Text = "Sound preferences applied.";
                    return;
                }
                candidate = await audio.AttachAsync(key.InstanceId, source.Token);
                if (!ReferenceEquals(audioStop, source) || !IsCurrent(client, Page.Linux, rev, source.Token)) return;
                if (candidate == null || !candidate.IsValid || candidate.InstanceId != key.InstanceId)
                    throw new InvalidOperationException("Invalid sound attachment.");
                audioAttachment = candidate;
                candidate = null;
                audioUnavailable = audioAttachment.Available ? null
                    : string.IsNullOrEmpty(audioAttachment.Detail) ? "no usable host audio endpoint" : audioAttachment.Detail;
                var current = await audio.StatusAsync(key.InstanceId, source.Token);
                if (!ReferenceEquals(audioStop, source) || !IsCurrent(client, Page.Linux, rev, source.Token)) return;
                ApplyAudioStatus(current, key);
                feedback.Text = "Sound preferences applied.";
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (ReferenceEquals(audioStop, source))
                {
                    DetachAudio();
                    audioState.Text = ExplainAudio(e);
                }
            }
            finally
            {
                if (candidate != null) ReleaseAudio(candidate);
                if (ReferenceEquals(audioStop, source)) audioStop = null;
                source.Dispose();
                UpdateControls();
            }
        }
    }

    static string ExplainAudio(Exception error) => error switch
    {
        InvalidOperationException { Message: var message } when message.Contains("exit 95", StringComparison.Ordinal) =>
            "This machine has no sound relay in its boot assets.",
        InvalidOperationException { Message: var message } when message.Contains("exit 13", StringComparison.Ordinal) =>
            "Sound is not enabled for this run.",
        InvalidOperationException { Message: var message } when message.Contains("already has an audio presenter", StringComparison.Ordinal) =>
            "This machine already has a sound presenter.",
        UnauthorizedAccessException => "The broker did not authorize a sound lease for this machine.",
        _ => Explain(error)
    };

    void DetachAudio()
    {
        var held = audioAttachment;
        audioAttachment = null;
        if (held != null) ReleaseAudio(held);
    }

    /// <summary>Reclaim on page switch, selection change, disconnect, stop or lease revocation:
    /// cancels pending work, releases the lease and clears both explicit switches.</summary>
    void StopAudio()
    {
        var source = audioStop;
        audioStop = null;
        source?.Cancel();
        DetachAudio();
        audioUnavailable = null;
        audioPlayback.IsChecked = false;
        audioMicrophone.IsChecked = false;
    }

    static void ReleaseAudio(IChrixAudioAttachment attachment) => _ = ReleaseAudioAsync(attachment);

    static async Task ReleaseAudioAsync(IChrixAudioAttachment attachment)
    {
        try { await attachment.DisposeAsync().ConfigureAwait(false); }
        catch (Exception e) when (Recoverable(e)) { }
    }
}
