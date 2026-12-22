// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    readonly TextBox configCpus = Field("ConfigCpus", UiStrings.T("settings.cpus"), 10),
        configRam = Field("ConfigRam", UiStrings.T("settings.ram"), 10),
        retainSeconds = Field("RetentionSeconds", UiStrings.T("settings.capture_retain"), 5),
        writePrefixes = Field("EventWritePrefixes", UiStrings.T("settings.capture_prefixes"), 2056);
    readonly CheckBox configLive = new() { Name = "ConfigLive", Content = UiStrings.T("settings.live") },
        enableCapture = new() { Name = "EnableCapture", Content = UiStrings.T("settings.capture_enable") },
        setPrefixes = new() { Name = "ReplacePrefixes", Content = UiStrings.T("settings.capture_replace") };
    readonly TextBlock settingsSummary = Text(UiStrings.T("common.select_prompt"), "SettingsState"),
        captureState = Text(UiStrings.T("settings.capture_none"), "CaptureState"),
        locksSummary = Text("", "LockState");
    readonly ListBox locks = List("WorkspaceLocks");

    readonly TextBlock settingsTitle = new() { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
    readonly TextBlock settingsSubtitle = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock appearanceTitle = new(), appearanceDesc = new();
    readonly TextBlock resourcesTitle = new(), resourcesDesc = new();
    readonly TextBlock captureTitle = new(), captureDesc = new();
    readonly TextBlock capsTitle = new(), capsDesc = new();
    readonly TextBlock locksTitle = new();
    readonly TextBlock aboutTitle = new(), aboutDesc = new();
    readonly TextBlock themeLabel = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock langLabel = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock diagModeLabel = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock diagPipeLabel = new() { FontSize = 12, FontFamily = new FontFamily(Fluent2Tokens.FontMono), TextWrapping = TextWrapping.Wrap };
    readonly TextBlock diagLicenseLabel = new() { FontSize = 12, Text = "License: APACHE2.0NC-1.0 · Avalonia 12.1.3 · Fluent 2" };
    readonly ComboBox themePicker = new() { Name = "ThemeSelector", MinWidth = 124 };
    readonly ComboBox langPicker = new() { Name = "LanguageSelector", MinWidth = 132 };
    readonly WrapPanel capsPanel = new() { ItemSpacing = 6, LineSpacing = 6 };
    readonly List<(string Name, Border Chip, TextBlock Label)> capChips = [];

    Border? capsCountPill;
    TextBlock? capsCountLabel;
    Button? applyConfigBtn, applyCaptureBtn;
    MachineRow? settingsBaseline;
    bool syncingPrefs;
    bool settingsEventsWired;
    bool hasCaptureApply;
    bool lastCaptureEnabled;
    int lastCapturePrefixes;
    int lastCaptureRetention;

    static string CpusText(MachineRow row) => row.Cpus.ToString(CultureInfo.InvariantCulture);
    static string RamText(MachineRow row) => row.RamMiB.ToString(CultureInfo.InvariantCulture);

    void SyncSettingsDraft(MachineRow? current, bool reset = false)
    {
        var previous = settingsBaseline;
        if (current is not { } machine)
        {
            settingsBaseline = null;
            if (previous != null || reset)
            {
                configCpus.Text = configRam.Text = "";
                configLive.IsChecked = false;
            }
            return;
        }
        if (reset || previous is null || previous.Key != machine.Key)
        {
            settingsBaseline = machine;
            configCpus.Text = CpusText(machine);
            configRam.Text = RamText(machine);
            configLive.IsChecked = machine.Live;
            return;
        }
        // Only untouched fields follow a refreshed receipt. An unrelated RAM edit must
        // not revert a CPU change made in the other client while this page was open. The
        // edit baseline keeps the revision of the originally loaded object while any field
        // is dirty, so a stale draft can never be submitted under a newer revision.
        bool dirty = !Follows(configCpus, CpusText(previous), CpusText(machine))
            | !Follows(configRam, RamText(previous), RamText(machine))
            | !Follows(configLive, previous.Live, machine.Live);
        if (!dirty || previous.Revision is null) settingsBaseline = machine;
    }

    // Untouched fields adopt the new receipt; explicit edits stay and are evaluated against
    // the rebased object on the next explicit apply. Used after a confirmed apply (receipt)
    // and after a -32005 conflict (latest receipt) so "check current and try explicitly" works.
    void RebaseSettingsDraft(MachineRow row)
    {
        var previous = settingsBaseline;
        if (previous is null || previous.Key != row.Key)
        {
            SyncSettingsDraft(row, reset: true);
            return;
        }
        _ = Follows(configCpus, CpusText(previous), CpusText(row));
        _ = Follows(configRam, RamText(previous), RamText(row));
        _ = Follows(configLive, previous.Live, row.Live);
        settingsBaseline = row;
    }

    static bool Follows(TextBox field, string previous, string current)
    {
        if (field.Text != previous) return false;
        field.Text = current;
        return true;
    }

    static bool Follows(CheckBox field, bool previous, bool current)
    {
        if (field.IsChecked != previous) return false;
        field.IsChecked = current;
        return true;
    }

    static MachineRow RowFor(Machine receipt) => new(Identity(receipt), receipt.Arch, receipt.State,
        receipt.Cpus, receipt.RamMiB, receipt.Image, receipt.Live, receipt.Revision);

    Control BuildSettings()
    {
        settingsTitle.Bind(TextBlock.ForegroundProperty, settingsTitle.GetResourceObservable("F2TextPrimaryBrush"));
        settingsSubtitle.Bind(TextBlock.ForegroundProperty, settingsSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        themeLabel.Bind(TextBlock.ForegroundProperty, themeLabel.GetResourceObservable("F2TextSecondaryBrush"));
        langLabel.Bind(TextBlock.ForegroundProperty, langLabel.GetResourceObservable("F2TextSecondaryBrush"));
        diagModeLabel.Bind(TextBlock.ForegroundProperty, diagModeLabel.GetResourceObservable("F2TextSecondaryBrush"));
        diagPipeLabel.Bind(TextBlock.ForegroundProperty, diagPipeLabel.GetResourceObservable("F2TextTertiaryBrush"));
        diagLicenseLabel.Bind(TextBlock.ForegroundProperty, diagLicenseLabel.GetResourceObservable("F2TextTertiaryBrush"));
        settingsSummary.FontSize = 12;
        settingsSummary.Bind(TextBlock.ForegroundProperty, settingsSummary.GetResourceObservable("F2TextSecondaryBrush"));
        captureState.FontSize = 12;
        captureState.Bind(TextBlock.ForegroundProperty, captureState.GetResourceObservable("F2TextSecondaryBrush"));
        locksSummary.FontSize = 12;
        locksSummary.Bind(TextBlock.ForegroundProperty, locksSummary.GetResourceObservable("F2TextSecondaryBrush"));

        if (!settingsEventsWired)
        {
            settingsEventsWired = true;
            themePicker.SelectionChanged += (_, _) =>
            {
                if (syncingPrefs) return;
                ChrixUiPreferences.Theme = themePicker.SelectedIndex switch
                {
                    1 => ChrixThemeMode.Light,
                    2 => ChrixThemeMode.Dark,
                    _ => ChrixThemeMode.System
                };
            };
            langPicker.SelectionChanged += (_, _) =>
            {
                if (syncingPrefs) return;
                ChrixUiPreferences.Language = langPicker.SelectedIndex switch
                {
                    1 => ChrixUiLanguage.Chinese,
                    2 => ChrixUiLanguage.English,
                    _ => ChrixUiLanguage.Auto
                };
            };
        }

        // 1. Appearance & Language card
        var prefsRight = new WrapPanel
        {
            Orientation = Orientation.Horizontal,
            ItemSpacing = 10,
            LineSpacing = 6,
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { themeLabel, themePicker } },
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { langLabel, langPicker } }
            }
        };
        var appearanceCard = Fluent2Controls.SettingsCard(Fluent2Icons.Sun, appearanceTitle, appearanceDesc, prefsRight);

        // 2. Stopped-machine Resources card
        configCpus.CornerRadius = Fluent2Tokens.RadiusControl;
        configRam.CornerRadius = Fluent2Tokens.RadiusControl;
        applyConfigBtn = Command("ApplyConfiguration", UiStrings.T("settings.apply_cfg"), ApplyConfiguration,
            () => Editing && Selected?.State == MachineState.Stopped);
        Fluent2Controls.StylePrimaryButton(applyConfigBtn);
        var resourcesBody = new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Row(configCpus, configRam, configLive, applyConfigBtn),
                settingsSummary
            }
        };
        var resourcesCard = Fluent2Controls.SettingsCard(Fluent2Icons.Memory, resourcesTitle, resourcesDesc, new Border(), resourcesBody);

        // 3. Kernel Event Capture card
        retainSeconds.CornerRadius = Fluent2Tokens.RadiusControl;
        writePrefixes.AcceptsReturn = true;
        writePrefixes.MinHeight = 68;
        writePrefixes.MaxHeight = 120;
        writePrefixes.FontFamily = new FontFamily(Fluent2Tokens.FontMono);
        writePrefixes.CornerRadius = Fluent2Tokens.RadiusControl;
        applyCaptureBtn = Command("ApplyCapture", UiStrings.T("settings.capture_apply"), ApplyCapture,
            () => Editing && Selected != null && Has(MachineCapabilities.KernelEvents));
        Fluent2Controls.StylePrimaryButton(applyCaptureBtn);
        var captureBody = new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Row(enableCapture, retainSeconds, setPrefixes),
                writePrefixes,
                Row(applyCaptureBtn),
                captureState
            }
        };
        var captureCard = Fluent2Controls.SettingsCard(Fluent2Icons.Record, captureTitle, captureDesc, new Border(), captureBody);

        // 4. Negotiated Capabilities Matrix card (all 25 MachineCapabilities.All)
        capsPanel.Children.Clear();
        capChips.Clear();
        foreach (var spec in MachineCapabilities.All)
        {
            var chip = Fluent2Controls.Chip(spec.Name, BadgeTone.Neutral);
            var label = (TextBlock)chip.Child!;
            label.FontFamily = new FontFamily(Fluent2Tokens.FontMono);
            string tip = spec.Requires.Count > 0
                ? $"{spec.Name} ({spec.WorkItem})\n{spec.Description}\nRequires: {string.Join(", ", spec.Requires)}"
                : $"{spec.Name} ({spec.WorkItem})\n{spec.Description}";
            ToolTip.SetTip(chip, tip);
            capChips.Add((spec.Name, chip, label));
            capsPanel.Children.Add(chip);
        }
        (capsCountPill, _, capsCountLabel) = Fluent2Controls.StatusPill($"0 / {MachineCapabilities.All.Count}", BadgeTone.Neutral);
        var capsCard = Fluent2Controls.SettingsCard(Fluent2Icons.Check, capsTitle, capsDesc, capsCountPill, capsPanel);

        var stack = new StackPanel
        {
            Spacing = 12,
            MaxWidth = 1040,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Margin = new Thickness(8, 4, 8, 24)
        };
        stack.Children.AddRange([
            appearanceCard,
            resourcesCard,
            captureCard,
            capsCard
        ]);

        // 5. Workspace Locks card (workspace host only)
        if (host.IsWorkspace)
        {
            var locksBody = new StackPanel { Spacing = 8, Children = { locksSummary, locks } };
            stack.Children.Add(Fluent2Controls.SettingsCard(Fluent2Icons.Shield, locksTitle, null, new Border(), locksBody));
        }

        // 6. Host Connection, Diagnostics & About card
        var aboutBody = new StackPanel
        {
            Spacing = 4,
            Children = { diagModeLabel, diagPipeLabel, diagLicenseLabel }
        };
        var aboutCard = Fluent2Controls.SettingsCard(Fluent2Icons.Info, aboutTitle, aboutDesc, Fluent2Controls.CreateLogoBadge(40), aboutBody);
        stack.Children.Add(aboutCard);

        UpdateSettingsLocale();
        RefreshCapabilityChips(connection?.Client?.Capabilities);
        return Scroll(stack);
    }

    void SyncPreferencePickers()
    {
        syncingPrefs = true;
        try
        {
            themePicker.ItemsSource = new[]
            {
                UiStrings.T("common.theme.system"),
                UiStrings.T("common.theme.light"),
                UiStrings.T("common.theme.dark")
            };
            themePicker.SelectedIndex = ChrixUiPreferences.Theme switch
            {
                ChrixThemeMode.Light => 1,
                ChrixThemeMode.Dark => 2,
                _ => 0
            };

            langPicker.ItemsSource = new[]
            {
                UiStrings.T("common.lang.auto"),
                UiStrings.T("common.lang.zh"),
                UiStrings.T("common.lang.en")
            };
            langPicker.SelectedIndex = ChrixUiPreferences.Language switch
            {
                ChrixUiLanguage.Chinese => 1,
                ChrixUiLanguage.English => 2,
                _ => 0
            };
        }
        finally { syncingPrefs = false; }
    }

    void RefreshCapabilityChips(IReadOnlySet<string>? negotiated)
    {
        int count = 0;
        foreach (var (name, chip, label) in capChips)
        {
            bool present = negotiated?.Contains(name) == true;
            if (present) count++;
            Fluent2Controls.ApplyBadgeTone(chip, null, label, present ? BadgeTone.Success : BadgeTone.Neutral);
        }
        if (capsCountPill != null && capsCountLabel != null)
        {
            int total = MachineCapabilities.All.Count;
            capsCountLabel.Text = $"{count} / {total}";
            BadgeTone tone = count == 0 ? BadgeTone.Neutral : count == total ? BadgeTone.Success : BadgeTone.Accent;
            Fluent2Controls.ApplyBadgeTone(capsCountPill, null, capsCountLabel, tone);
        }
        capsDesc.Text = ChrixUiPreferences.IsChinese
            ? $"已协商 {count} / {MachineCapabilities.All.Count} 项能力"
            : $"{count} / {MachineCapabilities.All.Count} negotiated";
        var pipe = connection?.Client?.PipeName;
        diagPipeLabel.Text = string.IsNullOrEmpty(pipe)
            ? (ChrixUiPreferences.IsChinese ? "IPC 管道：—" : "Pipe: —")
            : (ChrixUiPreferences.IsChinese ? $"IPC 管道：\\\\.\\pipe\\{pipe}" : $"Pipe: \\\\.\\pipe\\{pipe}");
        diagLicenseLabel.Text = ChrixUiPreferences.IsChinese
            ? "许可证：APACHE2.0NC-1.0 · Avalonia 12.1.3 · Fluent 2"
            : "License: APACHE2.0NC-1.0 · Avalonia 12.1.3 · Fluent 2";
    }

    void ResetSettings()
    {
        hasCaptureApply = false;
        settingsSummary.Text = UiStrings.T("common.select_prompt");
        captureState.Text = UiStrings.T("settings.capture_none");
        writePrefixes.Text = retainSeconds.Text = "";
        setPrefixes.IsChecked = enableCapture.IsChecked = false;
        locksSummary.Text = "";
        locks.ItemsSource = null;
        RefreshCapabilityChips(connection?.Client?.Capabilities);
    }

    void SettingsFailed(string message)
    {
        settingsSummary.Text = message;
        locks.ItemsSource = null;
    }

    void UpdateSettingsAvailability()
    {
        bool editResources = Editing && Selected?.State == MachineState.Stopped;
        configCpus.IsReadOnly = configRam.IsReadOnly = !editResources;
        configLive.IsEnabled = editResources && (Has(MachineCapabilities.LiveFork) || Selected?.Live == true);
        RefreshCapabilityChips(connection?.Client?.Capabilities);
    }

    void UpdateSettingsLocale()
    {
        settingsTitle.Text = UiStrings.T("settings.title");
        settingsSubtitle.Text = UiStrings.T("settings.subtitle");
        appearanceTitle.Text = UiStrings.T("settings.appearance");
        appearanceDesc.Text = UiStrings.T("settings.appearance_desc");
        themeLabel.Text = UiStrings.T("common.theme");
        langLabel.Text = UiStrings.T("common.lang");
        resourcesTitle.Text = UiStrings.T("settings.resources");
        resourcesDesc.Text = UiStrings.T("settings.resources_desc");
        configCpus.PlaceholderText = UiStrings.T("settings.cpus");
        configRam.PlaceholderText = UiStrings.T("settings.ram");
        configLive.Content = UiStrings.T("settings.live");
        captureTitle.Text = UiStrings.T("settings.capture");
        captureDesc.Text = UiStrings.T("settings.capture_desc");
        enableCapture.Content = UiStrings.T("settings.capture_enable");
        retainSeconds.PlaceholderText = UiStrings.T("settings.capture_retain");
        setPrefixes.Content = UiStrings.T("settings.capture_replace");
        writePrefixes.PlaceholderText = UiStrings.T("settings.capture_prefixes");
        capsTitle.Text = UiStrings.T("settings.caps_title");
        locksTitle.Text = UiStrings.T("settings.locks_title");
        aboutTitle.Text = UiStrings.T("settings.about_title");
        aboutDesc.Text = UiStrings.T("settings.about_desc");
        diagModeLabel.Text = host.IsWorkspace
            ? UiStrings.T("settings.host_workspace")
            : UiStrings.F("settings.host_standalone", host.DaemonMode ?? "provided by local host");

        if (applyConfigBtn != null) Fluent2Controls.ButtonWithIcon(applyConfigBtn, Fluent2Icons.Check, UiStrings.T("settings.apply_cfg"), accent: true);
        if (applyCaptureBtn != null) Fluent2Controls.ButtonWithIcon(applyCaptureBtn, Fluent2Icons.Record, UiStrings.T("settings.capture_apply"), accent: true);

        if (hasCaptureApply)
        {
            captureState.Text = $"Last confirmed apply: {(lastCaptureEnabled ? UiStrings.T("common.enabled") : UiStrings.T("common.disabled"))} · " +
                $"{lastCapturePrefixes} file prefix(es) · retention {lastCaptureRetention} s.";
        }
        else
        {
            captureState.Text = UiStrings.T("settings.capture_none");
        }

        if (host.IsWorkspace && host.Policy is null)
            locksSummary.Text = UiStrings.T("settings.locks_readonly");

        SyncPreferencePickers();
        RefreshCapabilityChips(connection?.Client?.Capabilities);
    }

    void ApplyConfiguration()
    {
        if (Selected is not { } machine) return;
        if (settingsBaseline is not { } baseline || baseline.Key != machine.Key)
        {
            SyncSettingsDraft(machine, reset: true);
            if (settingsBaseline is not { } loaded) return;
            baseline = loaded;
        }
        if (!OptionalPositive(configCpus, out var cpus) || !OptionalPositive(configRam, out var ram))
        { feedback.Text = UiStrings.T("settings.cfg_invalid"); return; }
        bool live = configLive.IsChecked == true;
        // The request states the whole draft against the object the edit was loaded from,
        // pinned to that object's revision: a concurrent configure moved the daemon revision
        // and is rejected (-32005) instead of being silently overwritten.
        var args = new MachineConfigureParams
        {
            Name = baseline.Key.Name,
            ExpectedId = baseline.Key.InstanceId,
            Cpus = cpus is { } c && c != baseline.Cpus ? c : null,
            RamMiB = ram is { } r && r != baseline.RamMiB ? r : null,
            Live = live != baseline.Live ? live : null,
            ExpectedRevision = Has(MachineCapabilities.MachineRevision) ? baseline.Revision : null,
        };
        if (args.Cpus == null && args.RamMiB == null && args.Live == null) { feedback.Text = UiStrings.T("settings.cfg_none"); return; }
        var key = baseline.Key;
        Operate(UiStrings.T("settings.cfg_applied"), async (client, rev, token) =>
        {
            try
            {
                var receipt = Decode<Machine>(await Mutate(client, MachineConfigure, args, key, rev, token));
                if (rev == revision && Selected is { } current && current.Key == key) RebaseSettingsDraft(RowFor(receipt));
            }
            catch (ChrixRpcException e) when (e.Code == -32005)
            {
                // "check the current machine and try explicitly": rebase the draft to the
                // authoritative current receipt so the next explicit apply uses its revision.
                if (rev == revision && Selected is { } same && same.Key == key)
                {
                    MachineRow observed = same;
                    try
                    {
                        using var rebase = Deadline(token, 6);
                        var latest = Decode<Machine>(await client.CallAsync(MachineGet,
                            new MachineGetParams { Name = key.Name, ExpectedId = key.InstanceId }, rebase.Token));
                        observed = RowFor(latest);
                    }
                    catch (Exception refresh) when (Recoverable(refresh)) { }
                    if (rev == revision && Selected is { } now && now.Key == key) RebaseSettingsDraft(observed);
                }
                throw;
            }
        });
    }

    void ApplyCapture()
    {
        if (Selected is not { } machine) return;
        if (!OptionalPositive(retainSeconds, out var retention) || retention > 86400)
        { feedback.Text = "Retention must be 1–86400 seconds or omitted."; return; }
        var prefixes = setPrefixes.IsChecked == true ? (writePrefixes.Text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries) : null;
        var args = new EventConfigureParams
        {
            Name = machine.Key.Name,
            ExpectedId = machine.Key.InstanceId,
            Enabled = enableCapture.IsChecked == true,
            RetentionSeconds = retention,
            WritePrefixes = prefixes
        };
        Operate(UiStrings.T("settings.capture_applied"), async (client, rev, token) =>
        {
            var reply = Decode<EventConfigureResult>(await Mutate(client, EventsConfigure, args, machine.Key, rev, token));
            if (rev == revision)
            {
                hasCaptureApply = true;
                lastCaptureEnabled = reply.Enabled;
                lastCapturePrefixes = reply.WritePrefixes.Count;
                lastCaptureRetention = reply.RetentionSeconds;
                captureState.Text = $"Last confirmed apply: {(reply.Enabled ? UiStrings.T("common.enabled") : UiStrings.T("common.disabled"))} · " +
                    $"{reply.WritePrefixes.Count} file prefix(es) · retention {reply.RetentionSeconds} s.";
            }
        });
    }

    async Task LoadSettings(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        bool zh = ChrixUiPreferences.IsChinese;
        var lines = new List<string>
        {
            zh ? $"已协商能力：{client.Capabilities.Count} / {MachineCapabilities.All.Count}"
               : $"Capabilities: {client.Capabilities.Count} / {MachineCapabilities.All.Count}"
        };
        if (machine is { Key: var key })
        {
            if (client.Supports(MachineCapabilities.HostShares))
            {
                try
                {
                    var shares = await Read<Chrix.Sdk.Generated.ShareList>(client, MachineMethods.ShareList,
                        new ShareListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add((zh ? "9P 共享（仅客体挂载）：" : "9P shares (guest mount only): ") + (shares.Shares.Count == 0 ? UiStrings.T("common.none") :
                        string.Join(", ", shares.Shares.Select(s => $"{Display(s.Path, 96)} ({s.Mode})"))));
                }
                catch (ChrixRpcException e) { lines.Add((zh ? "共享：" : "Shares: ") + Explain(e)); }
            }
            if (client.Supports(MachineCapabilities.PortForward))
            {
                try
                {
                    var ports = await Read<Chrix.Sdk.Generated.PortList>(client, MachineMethods.PortList,
                        new PortListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add((zh ? "发布端口：" : "Ports: ") + (ports.Ports.Count == 0 ? UiStrings.T("common.none") : string.Join(", ", ports.Ports.Select(p =>
                        $"{p.Protocol} {Display(p.HostIp, 48)}:{p.HostPort} → {p.GuestPort}"))));
                }
                catch (ChrixRpcException e) { lines.Add((zh ? "端口：" : "Ports: ") + Explain(e)); }
            }
            if (client.Supports(MachineCapabilities.HostPermissions))
            {
                try
                {
                    var grants = await Read<Permissions>(client, PermissionsGet,
                        new PermissionsGetParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                    lines.Add((zh ? "已绑定宿主授权：" : "Bound host authorizations: ") + (grants.Grants.Count == 0 ? UiStrings.T("common.none") :
                        string.Join(", ", grants.Grants.Select(g => g.Kind).Distinct())));
                }
                catch (ChrixRpcException e) { lines.Add((zh ? "宿主授权：" : "Host authorizations: ") + Explain(e)); }
            }
        }
        if (!client.Supports(MachineCapabilities.KernelEvents)) lines.Add("Kernel event capture is unavailable.");
        if (!IsCurrent(client, Page.Settings, rev, token)) return;
        settingsSummary.Text = string.Join('\n', lines);
        RefreshCapabilityChips(client.Capabilities);
        if (!host.IsWorkspace) return;
        if (host.Policy is null)
        {
            locksSummary.Text = UiStrings.T("settings.locks_readonly");
            return;
        }
        try
        {
            using var deadline = Deadline(token, 5);
            var state = await host.Policy.ReadLocksAsync(machine?.Key, deadline.Token);
            if (!IsCurrent(client, Page.Settings, rev, token)) return;
            locksSummary.Text = state.Count == 0 ? UiStrings.T("settings.locks_none") : UiStrings.T("settings.locks_present");
            SetItems(locks, state.Take(128).OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => $"{Display(s.Key, 90)}  ·  {Display(s.State, 30)}" +
                (s.Scope is null ? "" : $"  ·  {Display(s.Scope, 40)}") + (s.Bound is null ? "" : $"  ·  {Display(s.Bound, 100)}")).ToArray());
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (!IsCurrent(client, Page.Settings, rev, token)) return;
            SetItems(locks, Array.Empty<string>());
            locksSummary.Text = UiStrings.T("settings.locks_unavail");
        }
    }
}
