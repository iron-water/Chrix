// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    enum LinuxStatusKind { SelectRunning, SelectQuery, Unavailable, Status, Custom }
    enum PresenterStatusKind { None, Acquiring, Attached, LeaseInvalid, Custom }
    enum AudioStatusKind { WorkspaceOnly, SelectRunning, StartFirst, LeaseEnded, Applying, TurningOff, Attached, AlreadyAttached, Off, DeviceUnavailable, Custom }

    readonly ContentControl linuxSlot = new()
    {
        Name = "LinuxApplicationsHost",
        MinHeight = 160,
        ClipToBounds = true,
        HorizontalContentAlignment = HorizontalAlignment.Stretch,
        VerticalContentAlignment = VerticalAlignment.Stretch
    };
    readonly TextBlock linuxTitle = new() { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
    readonly TextBlock linuxSubtitle = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock linuxDisplayCardTitle = new();
    readonly TextBlock linuxAudioCardTitle = new();
    readonly TextBlock linuxViewportPlaceholder = new() { FontSize = 13, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center, MaxWidth = 420 };
    readonly TextBlock linuxState = Text(UiStrings.T("linux.select_display"), "WaylandState"),
        presenterState = Text(UiStrings.T("linux.no_renderer"), "WaylandPresenterState");
    readonly CheckBox linuxEnable = new() { Name = "DisplayEnabled", Content = UiStrings.T("linux.enable_display") },
        linuxClipboard = new() { Name = "DisplayClipboard", Content = UiStrings.T("linux.allow_clipboard") };
    readonly CheckBox audioPlayback = new() { Name = "AudioPlayback", Content = UiStrings.T("linux.audio_play") },
        audioMicrophone = new() { Name = "AudioMicrophone", Content = UiStrings.T("linux.audio_mic") };
    readonly TextBlock audioState = Text(UiStrings.T("linux.audio_select_running"), "AudioState");

    Button? applyDisplayBtn, attachDisplayBtn, detachDisplayBtn, applyAudioBtn;
    Border? displayPill, audioPill;
    Ellipse? displayPillDot, audioPillDot;
    TextBlock? displayPillLabel, audioPillLabel;

    WaylandStatus? lastWayland;
    ChrixAudioStatus? lastAudioStatus;
    IChrixWaylandAttachment? linuxAttachment;
    CancellationTokenSource? linuxStop;
    IChrixAudioAttachment? audioAttachment;
    CancellationTokenSource? audioStop;
    string? audioUnavailable;
    Window? containingWindow;
    bool presentationOccluded;
    bool linuxEventsWired;

    LinuxStatusKind linuxStatusKind = LinuxStatusKind.SelectQuery;
    string linuxCustomMessage = "";
    PresenterStatusKind presenterStatusKind = PresenterStatusKind.None;
    string presenterCustomMessage = "";
    AudioStatusKind audioStatusKind = AudioStatusKind.SelectRunning;
    string audioCustomMessage = "";

    Control BuildLinux()
    {
        linuxTitle.Bind(TextBlock.ForegroundProperty, linuxTitle.GetResourceObservable("F2TextPrimaryBrush"));
        linuxSubtitle.Bind(TextBlock.ForegroundProperty, linuxSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        linuxViewportPlaceholder.Bind(TextBlock.ForegroundProperty, linuxViewportPlaceholder.GetResourceObservable("F2TextTertiaryBrush"));
        presenterState.FontSize = 11.5;
        presenterState.Bind(TextBlock.ForegroundProperty, presenterState.GetResourceObservable("F2TextTertiaryBrush"));

        if (!linuxEventsWired)
        {
            linuxEventsWired = true;
            audioPlayback.IsCheckedChanged += (_, _) =>
            {
                // The microphone opt-in is never implied by playback; turning playback off clears it.
                if (audioPlayback.IsChecked != true) audioMicrophone.IsChecked = false;
                UpdateControls();
            };
        }

        (displayPill, displayPillDot, displayPillLabel) = Fluent2Controls.StatusPill(UiStrings.T("common.disabled"), BadgeTone.Neutral);
        (audioPill, audioPillDot, audioPillLabel) = Fluent2Controls.StatusPill(
            UiStrings.T(host.Audio == null ? "common.disabled" : "state.stopped"), BadgeTone.Neutral);

        applyDisplayBtn = Command("ApplyDisplay", UiStrings.T("linux.apply_display"), ConfigureLinux,
            () => Editing && Selected != null && Has(MachineCapabilities.Wayland) && host.Wayland != null && lastWayland != null);
        Fluent2Controls.StylePrimaryButton(applyDisplayBtn);

        attachDisplayBtn = Command("AttachDisplay", UiStrings.T("linux.attach"), AttachLinux,
            () => Editing && Selected?.State == MachineState.Running && host.Wayland != null && lastWayland?.Enabled == true && linuxStop == null && !presentationOccluded);
        Fluent2Controls.StyleSubtleButton(attachDisplayBtn);

        detachDisplayBtn = Command("DetachDisplay", UiStrings.T("linux.detach"), DetachLinux, () => linuxStop != null);
        Fluent2Controls.StyleSubtleButton(detachDisplayBtn);

        var displayControls = new StackPanel
        {
            Spacing = 10,
            Children =
            {
                presenterState,
                Row(linuxEnable, linuxClipboard),
                Row(applyDisplayBtn, attachDisplayBtn, detachDisplayBtn)
            }
        };
        var displayCard = Fluent2Controls.SettingsCard(Fluent2Icons.Window, linuxDisplayCardTitle, linuxState, displayPill, displayControls);

        applyAudioBtn = Command("ApplyAudio", UiStrings.T("linux.audio_apply"), ApplyAudio, () => AudioEditable && audioStop == null);
        Fluent2Controls.StylePrimaryButton(applyAudioBtn);

        var audioControls = new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Row(audioPlayback, audioMicrophone),
                Row(applyAudioBtn)
            }
        };
        var audioCard = Fluent2Controls.SettingsCard(Fluent2Icons.Sound, linuxAudioCardTitle, audioState, audioPill, audioControls);

        var header = new StackPanel { Spacing = 12, Margin = new Thickness(0, 0, 0, 12) };
        header.Children.AddRange([displayCard, audioCard]);

        var viewportGrid = new Grid();
        viewportGrid.Children.Add(new StackPanel
        {
            Spacing = 10,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(16),
            Children = { Fluent2Icons.Icon(Fluent2Icons.Window, 32, "F2TextTertiaryBrush"), linuxViewportPlaceholder }
        });
        viewportGrid.Children.Add(linuxSlot);

        var viewportFrame = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            MinHeight = 180,
            Child = viewportGrid,
            BoxShadow = Fluent2Tokens.CardShadow(subtle: true)
        };
        viewportFrame.Bind(Border.BackgroundProperty, viewportFrame.GetResourceObservable("F2CardAltBrush"));
        viewportFrame.Bind(Border.BorderBrushProperty, viewportFrame.GetResourceObservable("F2BorderStrongBrush"));

        var panel = new DockPanel { LastChildFill = true, Margin = new Thickness(20, 16) };
        DockPanel.SetDock(header, Dock.Top);
        panel.Children.AddRange([header, viewportFrame]);

        audioStatusKind = host.Audio == null ? AudioStatusKind.WorkspaceOnly : AudioStatusKind.SelectRunning;
        UpdateLinuxLocale();
        return panel;
    }

    void SetLinuxStatus(LinuxStatusKind kind, string custom = "")
    {
        linuxStatusKind = kind;
        linuxCustomMessage = custom;
        RenderLinuxStatus();
    }

    void SetPresenterStatus(PresenterStatusKind kind, string custom = "")
    {
        presenterStatusKind = kind;
        presenterCustomMessage = custom;
        RenderPresenterStatus();
    }

    void SetAudioStatus(AudioStatusKind kind, string custom = "")
    {
        audioStatusKind = kind;
        audioCustomMessage = custom;
        RenderAudioStatus();
    }

    void RenderLinuxStatus()
    {
        linuxState.Text = linuxStatusKind switch
        {
            LinuxStatusKind.SelectRunning => UiStrings.T("linux.select_running"),
            LinuxStatusKind.Unavailable => UiStrings.T("linux.wayland_unavail"),
            LinuxStatusKind.Status when lastWayland is { } status => ChrixUiPreferences.IsChinese
                ? $"守护进程显示：{status.State switch { WaylandStatusState.Connected => "已连接", WaylandStatusState.Waiting => "等待中", _ => "已禁用" }} · 剪贴板{(status.ClipboardText ? "已允许" : "已禁用")}。" +
                    (host.Wayland == null ? UiStrings.T("linux.no_p6") : "")
                : $"Daemon display: {status.State} · clipboard {(status.ClipboardText ? UiStrings.T("common.enabled") : UiStrings.T("common.disabled"))}." +
                    (host.Wayland == null ? UiStrings.T("linux.no_p6") : ""),
            LinuxStatusKind.Custom => linuxCustomMessage,
            _ => UiStrings.T("linux.select_display")
        };

        if (displayPill != null && displayPillLabel != null)
        {
            BadgeTone tone;
            string label;
            if (!Has(MachineCapabilities.Wayland))
            {
                tone = BadgeTone.Neutral;
                label = UiStrings.T("common.disabled");
            }
            else if (linuxAttachment != null)
            {
                tone = BadgeTone.Success;
                label = UiStrings.T("common.enabled");
            }
            else if (lastWayland?.Enabled == true)
            {
                tone = BadgeTone.Accent;
                label = lastWayland.State.ToString();
            }
            else
            {
                tone = BadgeTone.Neutral;
                label = lastWayland != null ? lastWayland.State.ToString() : UiStrings.T("common.disabled");
            }
            displayPillLabel.Text = label;
            Fluent2Controls.ApplyBadgeTone(displayPill, displayPillDot, displayPillLabel, tone);
        }
        UpdateViewportPlaceholder();
    }

    void RenderPresenterStatus()
    {
        presenterState.Text = presenterStatusKind switch
        {
            PresenterStatusKind.Acquiring => UiStrings.T("linux.acquiring"),
            PresenterStatusKind.Attached => UiStrings.T("linux.attached"),
            PresenterStatusKind.LeaseInvalid => UiStrings.T("linux.lease_invalid"),
            PresenterStatusKind.Custom => presenterCustomMessage,
            _ => UiStrings.T("linux.no_renderer")
        };
        UpdateViewportPlaceholder();
    }

    void RenderAudioStatus()
    {
        audioState.Text = audioStatusKind switch
        {
            AudioStatusKind.WorkspaceOnly => UiStrings.T("linux.audio_workspace"),
            AudioStatusKind.StartFirst => UiStrings.T("linux.audio_start_first"),
            AudioStatusKind.LeaseEnded => UiStrings.T("linux.audio_ended"),
            AudioStatusKind.Applying => UiStrings.T("linux.audio_applying"),
            AudioStatusKind.TurningOff => UiStrings.T("linux.audio_offing"),
            AudioStatusKind.AlreadyAttached => UiStrings.T("linux.audio_already"),
            AudioStatusKind.Off => UiStrings.T("linux.audio_off"),
            AudioStatusKind.DeviceUnavailable => UiStrings.T("linux.audio_unavail") +
                (string.IsNullOrEmpty(audioUnavailable) ? "" : " " + audioUnavailable),
            AudioStatusKind.Attached when lastAudioStatus is { } s => FormatAudioAttached(s),
            AudioStatusKind.Custom => audioCustomMessage,
            _ => UiStrings.T("linux.audio_select_running")
        };

        if (audioPill != null && audioPillLabel != null)
        {
            var (tone, text) = audioStatusKind switch
            {
                AudioStatusKind.Attached => (BadgeTone.Success, UiStrings.T("common.enabled")),
                AudioStatusKind.Applying or AudioStatusKind.TurningOff => (BadgeTone.Warning, UiStrings.T("common.working")),
                AudioStatusKind.DeviceUnavailable or AudioStatusKind.LeaseEnded or AudioStatusKind.Custom => (BadgeTone.Danger, UiStrings.T("state.failed")),
                AudioStatusKind.WorkspaceOnly => (BadgeTone.Neutral, ChrixUiPreferences.IsChinese ? "仅桌面端" : "Desktop only"),
                _ => (BadgeTone.Neutral, UiStrings.T("common.disabled"))
            };
            audioPillLabel.Text = text;
            Fluent2Controls.ApplyBadgeTone(audioPill, audioPillDot, audioPillLabel, tone);
        }
    }

    static string FormatAudioAttached(ChrixAudioStatus status)
    {
        string caps = (status.Caps & 2) != 0 ? UiStrings.T("linux.audio_caps_both") : UiStrings.T("linux.audio_caps_play");
        string format = status.Rate > 0 ? $" · {status.Rate} Hz / {status.Channels} ch" : "";
        string guest = status.Connected ? UiStrings.T("linux.guest_connected") : UiStrings.T("linux.guest_waiting");
        return UiStrings.F("linux.audio_attached", caps, format, guest);
    }

    void UpdateViewportPlaceholder()
    {
        linuxViewportPlaceholder.IsVisible = linuxSlot.Content == null;
        linuxViewportPlaceholder.Text = presenterStatusKind == PresenterStatusKind.Acquiring
            ? UiStrings.T("linux.acquiring")
            : UiStrings.T("linux.no_renderer");
    }

    void ResetLinux()
    {
        lastWayland = null;
        lastAudioStatus = null;
        linuxEnable.IsChecked = linuxClipboard.IsChecked = false;
        audioPlayback.IsChecked = audioMicrophone.IsChecked = false;
        audioUnavailable = null;
        SetLinuxStatus(LinuxStatusKind.SelectRunning);
        SetPresenterStatus(PresenterStatusKind.None);
        SetAudioStatus(host.Audio == null ? AudioStatusKind.WorkspaceOnly : AudioStatusKind.SelectRunning);
    }

    void LinuxFailed(string message)
    {
        lastWayland = null;
        DetachLinux();
        StopAudio();
        SetLinuxStatus(LinuxStatusKind.Custom, message);
    }

    void UpdateLinuxAvailability()
    {
        audioPlayback.IsEnabled = AudioEditable;
        audioMicrophone.IsEnabled = AudioEditable && audioPlayback.IsChecked == true;
        UpdateViewportPlaceholder();
    }

    void UpdateLinuxLocale()
    {
        linuxTitle.Text = UiStrings.T("linux.title");
        linuxSubtitle.Text = UiStrings.T("linux.subtitle");
        linuxDisplayCardTitle.Text = UiStrings.T("linux.display_card");
        linuxAudioCardTitle.Text = UiStrings.T("linux.audio_card");
        linuxEnable.Content = UiStrings.T("linux.enable_display");
        linuxClipboard.Content = UiStrings.T("linux.allow_clipboard");
        audioPlayback.Content = UiStrings.T("linux.audio_play");
        audioMicrophone.Content = UiStrings.T("linux.audio_mic");

        if (applyDisplayBtn != null) Fluent2Controls.ButtonWithIcon(applyDisplayBtn, Fluent2Icons.Check, UiStrings.T("linux.apply_display"), accent: true);
        if (attachDisplayBtn != null) Fluent2Controls.ButtonWithIcon(attachDisplayBtn, Fluent2Icons.Window, UiStrings.T("linux.attach"));
        if (detachDisplayBtn != null) Fluent2Controls.ButtonWithIcon(detachDisplayBtn, Fluent2Icons.Stop, UiStrings.T("linux.detach"));
        if (applyAudioBtn != null) Fluent2Controls.ButtonWithIcon(applyAudioBtn, Fluent2Icons.Sound, UiStrings.T("linux.audio_apply"), accent: true);

        RenderLinuxStatus();
        RenderPresenterStatus();
        RenderAudioStatus();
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
        try
        {
            attachment.SetActive(active && attached && CurrentPage == Page.Linux &&
                Selected?.State == MachineState.Running && !presentationOccluded && containingWindow?.IsActive != false);
        }
        catch (Exception e) when (Recoverable(e))
        {
            DetachLinux();
            SetPresenterStatus(PresenterStatusKind.LeaseInvalid);
        }
    }

    void ConfigureLinux()
    {
        if (Selected is not { Key: var key }) return;
        bool enabled = linuxEnable.IsChecked == true;
        Operate(UiStrings.T("linux.applied"), async (client, rev, token) =>
        {
            var request = new WaylandConfigureParams
            {
                Name = key.Name,
                ExpectedId = key.InstanceId,
                Enabled = enabled,
                ClipboardText = enabled && linuxClipboard.IsChecked == true
            };
            var status = Decode<WaylandStatus>(await Mutate(client, WaylandConfigure, request, key, rev, token));
            if (IsCurrent(client, Page.Linux, rev, token)) ApplyWaylandStatus(status, key);
        });
    }

    async Task LoadLinux(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        await LoadAudioAsync(client, machine, rev, token);
        if (!Has(MachineCapabilities.Wayland)) { SetLinuxStatus(LinuxStatusKind.Unavailable); return; }
        if (machine is not { Key: var key }) { SetLinuxStatus(LinuxStatusKind.SelectQuery); return; }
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
        SetLinuxStatus(LinuxStatusKind.Status);
        if (!status.Enabled || linuxAttachment?.IsValid == false) DetachLinux();
        UpdateControls();
    }

    void AttachLinux()
    {
        if (host.Wayland is not { } presenter || Selected is not { Key: var key } || connection?.Client is not { } client) return;
        var source = CancellationTokenSource.CreateLinkedTokenSource(context.Token);
        linuxStop = source;
        int rev = revision;
        SetPresenterStatus(PresenterStatusKind.Acquiring);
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
                SetPresenterStatus(PresenterStatusKind.Attached);
                RenderLinuxStatus();
                UpdatePresentationActivity();
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (ReferenceEquals(linuxStop, source)) { DetachLinux(); SetPresenterStatus(PresenterStatusKind.Custom, Explain(e)); }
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
        SetPresenterStatus(PresenterStatusKind.None);
        RenderLinuxStatus();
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
            SetAudioStatus(AudioStatusKind.WorkspaceOnly);
            return;
        }
        if (machine is not { } row)
        {
            SetAudioStatus(AudioStatusKind.SelectRunning);
            return;
        }
        if (audioAttachment is { } held && (held.InstanceId != row.Key.InstanceId || !held.IsValid))
        {
            // A revoked lease or a superseded run is reclaimed before any new state is shown.
            StopAudio();
            SetAudioStatus(AudioStatusKind.LeaseEnded);
            return;
        }
        if (row.State != MachineState.Running)
        {
            SetAudioStatus(AudioStatusKind.StartFirst);
            return;
        }
        try
        {
            var status = await audio.StatusAsync(row.Key.InstanceId, token);
            if (IsCurrent(client, Page.Linux, rev, token)) ApplyAudioStatus(status, row.Key);
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (!token.IsCancellationRequested) SetAudioStatus(AudioStatusKind.Custom, ExplainAudio(e));
        }
    }

    void ApplyAudioStatus(ChrixAudioStatus status, ChrixMachineIdentity key)
    {
        if (audioAttachment is { } held && (held.InstanceId != key.InstanceId || !held.IsValid))
        {
            StopAudio();
            SetAudioStatus(AudioStatusKind.LeaseEnded);
            return;
        }
        lastAudioStatus = status;
        if (host.Audio == null) SetAudioStatus(AudioStatusKind.WorkspaceOnly);
        else if (audioAttachment is { } activeLease)
        {
            if (!activeLease.Available || !status.Available) SetAudioStatus(AudioStatusKind.DeviceUnavailable);
            else SetAudioStatus(AudioStatusKind.Attached);
        }
        else SetAudioStatus(status.Attached ? AudioStatusKind.AlreadyAttached : AudioStatusKind.Off);
        UpdateControls();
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
        SetAudioStatus(enabled ? AudioStatusKind.Applying : AudioStatusKind.TurningOff);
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
                    feedback.Text = UiStrings.T("linux.audio_applied");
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
                feedback.Text = UiStrings.T("linux.audio_applied");
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (ReferenceEquals(audioStop, source))
                {
                    DetachAudio();
                    SetAudioStatus(AudioStatusKind.Custom, ExplainAudio(e));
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
        lastAudioStatus = null;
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
