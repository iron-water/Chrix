// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Controls.Templates;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    sealed record ActivityRow(string Stamp, string Kind, string? Id, int? Exit)
    {
        public override string ToString() =>
            $"{Stamp}  ·  {Kind}{(Id is null ? "" : $"  ·  {Id}")}{(Exit is null ? "" : $" · exit {Exit}")}";
    }

    sealed record RecordingRow(string Name, string Tag, RecordingState State, bool IsChinese = false)
    {
        public override string ToString() => $"{Tag}  ·  {State}  ·  {Name}";
    }

    sealed record DockerContainerRow(string ContainerId, string Names, string State, string Image, string? MachineName)
    {
        public override string ToString() =>
            $"{Names}  ·  {State}  ·  {Image}  ·  {ContainerId}" + (MachineName is null ? "" : $"  [{MachineName}]");
    }

    sealed record CounterSnapshot(ulong Cpu, ulong Insns, ulong Mem, ulong Disk, ulong Rx, ulong Tx);

    sealed class DockerPage
    {
        internal readonly DockerMode Mode;
        internal readonly string Id;
        internal readonly TextBlock Status;
        internal readonly ListBox List;
        internal readonly CheckBox All;

        // Fluent 2 visual chrome & snippet state
        internal TextBlock HeadingText = null!;
        internal TextBlock SubtitleText = null!;
        internal TextBlock EndpointTitle = null!;
        internal TextBlock EndpointValue = null!;
        internal TextBlock ContextLabel = null!;
        internal Border ContextChip = null!;
        internal Border AdvertisedPill = null!;
        internal Ellipse AdvertisedDot = null!;
        internal TextBlock AdvertisedLabel = null!;
        internal Border CountPill = null!;
        internal TextBlock CountLabel = null!;
        internal TextBlock NoteText = null!;
        internal TextBlock EmptyHint = null!;
        internal TextBlock HostCmdText = null!;
        internal TextBlock EnvCmdText = null!;
        internal Button CopyHostBtn = null!;
        internal Button CopyEnvBtn = null!;
        internal TextBlock CopyHostLabel = null!;
        internal TextBlock CopyEnvLabel = null!;
        internal Border SnippetPanel = null!;
        internal Border StatusBar = null!;
        internal TextBlock? MarkReadyLabel;

        internal bool LastCapable = true;
        internal bool LastLoaded;
        internal bool LastAdvertised;
        internal bool LastMore;
        internal int LastCount;
        internal string? LastEndpoint;
        internal string? LastContextName;
        internal string? LastError;

        internal DockerPage(string id, DockerMode mode)
        {
            Id = id;
            Mode = mode;
            Status = Text(UiStrings.T("common.connecting"), id + "State");
            List = ChrixManagementView.List(id + "Containers");
            All = new CheckBox
            {
                Name = id + "ShowStopped",
                Content = UiStrings.T("docker.show_stopped"),
                IsChecked = true,
                VerticalAlignment = VerticalAlignment.Center
            };
        }

        internal void ClearRows(bool resetLoaded = true)
        {
            SetItems(List, Array.Empty<DockerContainerRow>());
            LastCount = 0;
            LastMore = false;
            if (resetLoaded)
            {
                LastLoaded = false;
                LastEndpoint = null;
                LastContextName = null;
                LastAdvertised = false;
            }
            LastError = null;
        }
    }

    // Core asserted fields (kept compatible across partial class files)
    readonly TextBlock statsSummary = Text("", "StatsSummary"),
        eventSummary = Text("", "ActivityState");
    readonly TextBox statsTask = Field("StatsTask", "", 128);
    readonly ListBox activity = List("ExecutionActivity");
    readonly Queue<ActivityRow> activityRows = new();
    EventCursor? activityCursor;
    string? activityRun, gapNotice;

    // Monitoring Fluent 2 state & controls
    readonly TabControl statsTabs = new() { Name = "MonitoringTabs" };
    readonly TextBox eventsFilter = Field("EventsFilter", "", 64);
    readonly TextBlock monTitleText = new(), monSubtitleText = new(), monTaskHint = new(),
        monTierNote = new(), monActivityTitle = new(), monSummaryTitle = new(),
        monTabMetricsText = new(), monTabBudgetsText = new(), monTabReplayText = new(),
        monScopeLabel = new(), monActivityEmpty = new();
    TextBlock monActivityCountLabel = new();
    readonly Border monScopePill = new() { CornerRadius = Fluent2Tokens.RadiusPill, Padding = new Thickness(9, 4) };
    Border? monActivityCountPill, monSummaryScopePill, monStatusBar, monActivityBar;
    Ellipse? monStatusDot;
    TextBlock? monStatusLabel, monSummaryScopeLabel;

    // KPI tiles & live sparklines
    readonly TextBlock[] kpiLabels = [new(), new(), new(), new(), new()];
    TextBlock[] kpiValues = [];
    TextBlock[] kpiHints = [];
    readonly Fluent2Controls.MiniSparkline[] sparklines =
    [
        new() { StrokeKey = "F2AccentBrush", Height = 38, MinWidth = 72 },
        new() { StrokeKey = "F2InfoBrush", Height = 38, MinWidth = 72 },
        new() { StrokeKey = "F2SuccessBrush", Height = 38, MinWidth = 72 },
        new() { StrokeKey = "F2WarningBrush", Height = 38, MinWidth = 72 },
        new() { StrokeKey = "F2AccentBrush", Height = 38, MinWidth = 72 },
    ];
    CounterSnapshot? prevCounters;
    string? prevCounterScope;
    MetricsResult? lastMetrics;
    string? statsStateKind = "select"; // select | refreshing | unavail | error | ok
    string? statsStateDetail;
    string? eventStateKind = "waiting"; // waiting | unavail | no_run | error | ok
    string? eventStateDetail;
    bool lastEventHasRun;

    // Budgets tab controls
    readonly TextBox budgetCpu = Field("BudgetCpuLimit", "", 24),
        budgetInsns = Field("BudgetInsnLimit", "", 24),
        budgetMem = Field("BudgetMemLimit", "", 24),
        budgetDisk = Field("BudgetDiskLimit", "", 24),
        budgetRx = Field("BudgetRxLimit", "", 24),
        budgetTx = Field("BudgetTxLimit", "", 24);
    readonly ComboBox budgetAction = new() { Name = "BudgetAction", MinWidth = 150 };
    readonly ComboBoxItem budgetPauseItem = new(), budgetTermItem = new();
    readonly TextBlock budgetTitleText = new(), budgetScopeText = new(), budgetActionLabel = new(),
        budgetState = Text("", "BudgetState"),
        budgetCpuLbl = new(), budgetInsnsLbl = new(), budgetMemLbl = new(),
        budgetDiskLbl = new(), budgetRxLbl = new(), budgetTxLbl = new();
    Border? budgetStateBar, budgetScopePill;
    TextBlock? budgetGetLbl, budgetSetLbl, budgetResumeLbl, budgetClearLbl;
    string? budgetStatusKind; // null | unavail | loaded | none | error | saved | cleared | resumed
    Budget? lastLoadedBudget;
    string? budgetStatusDetail;

    // Replay tab controls
    readonly TextBox replayTag = Field("ReplayTag", "", 40),
        replayTarget = Field("ReplayTarget", "", 40);
    readonly ListBox replayList = List("ReplayRecordings");
    readonly TextBlock replayTitleText = new(), replayHintText = new(),
        replayTagLbl = new(), replayTargetLbl = new(), replayEmptyText = new(),
        replayState = Text("", "ReplayState");
    Border? replayStateBar;
    TextBlock? replayRecLbl, replayStopLbl, replayStartLbl, replayDropLbl;
    string? replayStatusKind; // null | unavail | loaded | error
    string? replayStatusDetail;
    int lastReplayCount;
    bool lastReplayMore;

    // Docker pages
    readonly DockerPage engine = new("Engine", DockerMode.Engine),
        isolated = new("Isolated", DockerMode.Isolated);

    static string L(string zh, string en) => ChrixUiPreferences.IsChinese ? zh : en;

    Control BuildStatistics()
    {
        statsSummary.FontFamily = new FontFamily(Fluent2Tokens.FontMono);
        statsSummary.FontSize = 12.5;
        statsSummary.LineHeight = 20;
        statsSummary.Bind(TextBlock.ForegroundProperty, statsSummary.GetResourceObservable("F2TextPrimaryBrush"));

        statsTask.MinWidth = 220;
        statsTask.MaxWidth = 340;
        statsTask.TextChanged += (_, _) =>
        {
            prevCounters = null;
            prevCounterScope = null;
            statsStateKind = "refreshing";
            statsStateDetail = null;
            RenderStatsText();
            UpdateBudgetScopeLabel();
            UpdateControls();
            Wake();
        };

        var clearTaskBtn = new Button { Name = "ClearStatsTask", Padding = new Thickness(9, 6), VerticalAlignment = VerticalAlignment.Center };
        Fluent2Controls.StyleSubtleButton(clearTaskBtn);
        clearTaskBtn.Content = Fluent2Icons.Icon(Fluent2Icons.Trash, 13, "F2TextSecondaryBrush");
        clearTaskBtn.Click += (_, _) => statsTask.Text = "";

        eventsFilter.MinWidth = 190;
        eventsFilter.TextChanged += (_, _) => RenderActivity();

        // Header card
        var headerIcon = new Border
        {
            Width = 40,
            Height = 40,
            CornerRadius = Fluent2Tokens.RadiusCard,
            VerticalAlignment = VerticalAlignment.Center,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Chart, 20)
        };
        headerIcon.Bind(Border.BackgroundProperty, headerIcon.GetResourceObservable("F2AccentSubtleBrush"));

        monTitleText.FontSize = 19;
        monTitleText.FontWeight = FontWeight.SemiBold;
        monTitleText.FontFamily = new FontFamily(Fluent2Tokens.FontDisplay);
        monTitleText.Bind(TextBlock.ForegroundProperty, monTitleText.GetResourceObservable("F2TextPrimaryBrush"));
        monSubtitleText.FontSize = 12.5;
        monSubtitleText.TextWrapping = TextWrapping.Wrap;
        monSubtitleText.Bind(TextBlock.ForegroundProperty, monSubtitleText.GetResourceObservable("F2TextSecondaryBrush"));

        var (statusPill, statusDot, statusLbl) = Fluent2Controls.StatusPill(L("待机", "Idle"), BadgeTone.Neutral);
        monStatusBar = statusPill;
        monStatusDot = statusDot;
        monStatusLabel = statusLbl;

        var titleGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"),
            ColumnSpacing = 12
        };
        titleGrid.Children.Add(headerIcon);
        var titleStack = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { monTitleText, monSubtitleText } };
        Grid.SetColumn(titleStack, 1);
        titleGrid.Children.Add(titleStack);

        monScopeLabel.FontSize = 11.5;
        monScopeLabel.FontWeight = FontWeight.Medium;
        monScopePill.Child = monScopeLabel;
        monScopePill.VerticalAlignment = VerticalAlignment.Center;
        Fluent2Controls.ApplyBadgeTone(monScopePill, null, monScopeLabel, BadgeTone.Accent);

        monTaskHint.FontSize = 11.5;
        monTaskHint.TextWrapping = TextWrapping.Wrap;
        monTaskHint.VerticalAlignment = VerticalAlignment.Center;
        monTaskHint.Bind(TextBlock.ForegroundProperty, monTaskHint.GetResourceObservable("F2TextTertiaryBrush"));

        var scopeRow = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,Auto,Auto,*"),
            ColumnSpacing = 8
        };
        scopeRow.Children.Add(statsTask);
        Grid.SetColumn(clearTaskBtn, 1);
        scopeRow.Children.Add(clearTaskBtn);
        Grid.SetColumn(monScopePill, 2);
        scopeRow.Children.Add(monScopePill);
        Grid.SetColumn(monTaskHint, 3);
        scopeRow.Children.Add(monTaskHint);

        var scopeBar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        scopeBar.Children.Add(scopeRow);
        Grid.SetColumn(statusPill, 1);
        scopeBar.Children.Add(statusPill);

        var headerCard = Fluent2Controls.Card(scopeBar, new Thickness(16, 11));

        // Build 3 crisp Fluent 2 sub-tabs (Metrics & Events default so asserted controls render immediately!)
        var metricsTab = BuildSubTabItem(Fluent2Icons.Gauge, monTabMetricsText, BuildMetricsAndEventsTab());
        var budgetsTab = BuildSubTabItem(Fluent2Icons.Shield, monTabBudgetsText, BuildBudgetsTab());
        var replayTab = BuildSubTabItem(Fluent2Icons.Record, monTabReplayText, BuildReplayTab());
        statsTabs.ItemsSource = new[] { metricsTab, budgetsTab, replayTab };
        statsTabs.SelectedIndex = 0;
        statsTabs.SelectionChanged += (_, e) =>
        {
            if (!ReferenceEquals(e.Source, statsTabs)) return;
            UpdateControls();
            Wake();
        };

        UpdateMonitoringLocale();
        RenderStatsText();
        RenderEventSummary();
        RenderActivity();
        RenderBudgetState();
        RenderReplayState();

        var root = new StackPanel { Spacing = 14, Children = { headerCard, statsTabs } };
        return Scroll(root);
    }

    Control BuildMetricsAndEventsTab()
    {
        // 5-tile KPI strip with live MiniSparklines
        var kpiIcons = new[] { Fluent2Icons.Gauge, Fluent2Icons.Chart, Fluent2Icons.Memory, Fluent2Icons.Folder, Fluent2Icons.Globe };
        var kpiGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*,*,*"), ColumnSpacing = 10 };
        kpiValues = new TextBlock[5];
        kpiHints = new TextBlock[5];
        for (int i = 0; i < 5; i++)
        {
            var (tile, val, hint) = Fluent2Controls.KpiTile(kpiIcons[i], kpiLabels[i], "—", "");
            val.FontSize = 18;
            if (tile.Child is StackPanel sp) sp.Children.Add(sparklines[i]);
            kpiValues[i] = val;
            kpiHints[i] = hint;
            Grid.SetColumn(tile, i);
            kpiGrid.Children.Add(tile);
        }

        // Counter Summary card (contains StatsSummary)
        var (sumPill, _, sumLbl) = Fluent2Controls.StatusPill(L("整机", "machine"), BadgeTone.Info);
        monSummaryScopePill = sumPill;
        monSummaryScopeLabel = sumLbl;

        monTierNote.FontSize = 11.5;
        monTierNote.TextWrapping = TextWrapping.Wrap;
        monTierNote.Bind(TextBlock.ForegroundProperty, monTierNote.GetResourceObservable("F2TextTertiaryBrush"));

        var summaryCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Fluent2Controls.SectionHeader(monSummaryTitle, sumPill),
                statsSummary,
                Fluent2Controls.Separator(),
                monTierNote
            }
        }, new Thickness(18, 14));

        // Execution & Budget Activity card (contains ActivityState & ExecutionActivity)
        var (actPill, _, actLbl) = Fluent2Controls.StatusPill("0", BadgeTone.Neutral);
        monActivityCountPill = actPill;
        monActivityCountLabel = actLbl;

        var filterWrap = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusButton,
            Padding = new Thickness(0),
            Child = new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("Auto,*"),
                ColumnSpacing = 6,
                Children = { Fluent2Icons.Icon(Fluent2Icons.Search, 14, "F2TextTertiaryBrush"), eventsFilter }
            }
        };
        Grid.SetColumn(eventsFilter, 1);

        var actTrailing = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center, Children = { filterWrap, actPill } };
        monActivityBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, eventSummary, BadgeTone.Info);

        activity.MinHeight = 140;
        activity.MaxHeight = 320;
        activity.ItemTemplate = new FuncDataTemplate<ActivityRow>((row, _) => BuildActivityItem(row));
        activity.Bind(ListBox.BackgroundProperty, activity.GetResourceObservable("F2CardAltBrush"));
        activity.Bind(ListBox.BorderBrushProperty, activity.GetResourceObservable("F2BorderBrush"));
        activity.BorderThickness = new Thickness(1);
        activity.CornerRadius = Fluent2Tokens.RadiusControl;

        monActivityEmpty.FontSize = 12;
        monActivityEmpty.HorizontalAlignment = HorizontalAlignment.Center;
        monActivityEmpty.Margin = new Thickness(0, 8, 0, 4);
        monActivityEmpty.Bind(TextBlock.ForegroundProperty, monActivityEmpty.GetResourceObservable("F2TextTertiaryBrush"));

        var activityCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Fluent2Controls.SectionHeader(monActivityTitle, actTrailing),
                monActivityBar,
                activity,
                monActivityEmpty
            }
        }, new Thickness(18, 14));

        return new StackPanel { Spacing = 12, Margin = new Thickness(0, 10, 0, 0), Children = { kpiGrid, summaryCard, activityCard } };
    }

    Control BuildActivityItem(ActivityRow? row)
    {
        if (row is null) return new Border();
        BadgeTone tone = row.Kind switch
        {
            "exec.started" => BadgeTone.Info,
            "exec.exited" => row.Exit is 0 or null ? BadgeTone.Success : BadgeTone.Danger,
            "exec.lost" => BadgeTone.Warning,
            "budget.exceeded" => BadgeTone.Danger,
            "budget.unavailable" => BadgeTone.Warning,
            _ => BadgeTone.Neutral
        };
        var stamp = new TextBlock
        {
            Text = row.Stamp,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center,
            MinWidth = 96
        };
        stamp.Bind(TextBlock.ForegroundProperty, stamp.GetResourceObservable("F2TextTertiaryBrush"));
        var kindChip = Fluent2Controls.Chip(row.Kind, tone);
        kindChip.VerticalAlignment = VerticalAlignment.Center;

        var idText = new TextBlock
        {
            Text = row.Id ?? "—",
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        idText.Bind(TextBlock.ForegroundProperty, idText.GetResourceObservable("F2TextPrimaryBrush"));

        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*,Auto"),
            ColumnSpacing = 10,
            Margin = new Thickness(4, 2)
        };
        grid.Children.Add(stamp);
        Grid.SetColumn(kindChip, 1);
        grid.Children.Add(kindChip);
        Grid.SetColumn(idText, 2);
        grid.Children.Add(idText);
        if (row.Exit is { } code)
        {
            var exitChip = Fluent2Controls.Chip($"exit {code}", code == 0 ? BadgeTone.Success : BadgeTone.Danger);
            Grid.SetColumn(exitChip, 3);
            grid.Children.Add(exitChip);
        }
        return grid;
    }

    Control BuildBudgetsTab()
    {
        budgetAction.ItemsSource = new[] { budgetPauseItem, budgetTermItem };
        budgetAction.SelectedIndex = 0;

        var scopePill = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusPill,
            Padding = new Thickness(9, 4),
            VerticalAlignment = VerticalAlignment.Center,
            Child = budgetScopeText
        };
        budgetScopePill = scopePill;
        budgetScopeText.FontSize = 11.5;
        budgetScopeText.FontWeight = FontWeight.Medium;
        budgetScopeText.VerticalAlignment = VerticalAlignment.Center;
        Fluent2Controls.ApplyBadgeTone(budgetScopePill, null, budgetScopeText, BadgeTone.Accent);

        budgetStateBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, budgetState, BadgeTone.Info);

        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto"),
            ColumnSpacing = 14,
            RowSpacing = 10
        };
        AddLabeledField(grid, 0, 0, budgetCpuLbl, budgetCpu);
        AddLabeledField(grid, 0, 1, budgetInsnsLbl, budgetInsns);
        AddLabeledField(grid, 1, 0, budgetMemLbl, budgetMem);
        AddLabeledField(grid, 1, 1, budgetDiskLbl, budgetDisk);
        AddLabeledField(grid, 2, 0, budgetRxLbl, budgetRx);
        AddLabeledField(grid, 2, 1, budgetTxLbl, budgetTx);

        budgetActionLabel.FontSize = 12;
        budgetActionLabel.FontWeight = FontWeight.Medium;
        budgetActionLabel.Bind(TextBlock.ForegroundProperty, budgetActionLabel.GetResourceObservable("F2TextSecondaryBrush"));
        var actionSlot = new StackPanel { Spacing = 4, Children = { budgetActionLabel, budgetAction } };
        Grid.SetRow(actionSlot, 3);
        Grid.SetColumn(actionSlot, 0);
        grid.Children.Add(actionSlot);

        var getBtn = Command("LoadBudget", "", LoadBudgetClicked, () => Ready && Selected != null && Has(MachineCapabilities.ResourceBudgets));
        Fluent2Controls.StyleSubtleButton(getBtn);
        budgetGetLbl = SetIconButton(getBtn, Fluent2Icons.Refresh, "mon.budget.get", accent: false);

        var setBtn = Command("SetBudget", "", SetBudgetClicked, () => Editing && Selected != null && Has(MachineCapabilities.ResourceBudgets));
        Fluent2Controls.StylePrimaryButton(setBtn);
        budgetSetLbl = SetIconButton(setBtn, Fluent2Icons.Check, "mon.budget.set", accent: true);

        var resumeBtn = Command("ResumeBudget", "", ResumeBudgetClicked, () => Editing && Selected != null && Has(MachineCapabilities.ResourceBudgets));
        Fluent2Controls.StyleSubtleButton(resumeBtn);
        budgetResumeLbl = SetIconButton(resumeBtn, Fluent2Icons.Play, "mon.budget.resume", accent: false);

        var clearBtn = Command("ClearBudget", "", ClearBudgetClicked, () => Editing && Selected != null && Has(MachineCapabilities.ResourceBudgets));
        Fluent2Controls.StyleDangerButton(clearBtn);
        budgetClearLbl = SetIconButton(clearBtn, Fluent2Icons.Trash, "mon.budget.clear", accent: false);

        var btnRow = Row(getBtn, setBtn, resumeBtn, clearBtn);

        var card = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                Fluent2Controls.SectionHeader(budgetTitleText, budgetScopePill),
                budgetStateBar,
                grid,
                Fluent2Controls.Separator(),
                btnRow
            }
        }, new Thickness(18, 16));

        return new StackPanel { Spacing = 12, Margin = new Thickness(0, 10, 0, 0), Children = { card } };
    }

    Control BuildReplayTab()
    {
        replayStateBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, replayState, BadgeTone.Info);

        replayHintText.FontSize = 12;
        replayHintText.TextWrapping = TextWrapping.Wrap;
        replayHintText.Bind(TextBlock.ForegroundProperty, replayHintText.GetResourceObservable("F2TextSecondaryBrush"));

        replayTagLbl.FontSize = 12;
        replayTagLbl.FontWeight = FontWeight.Medium;
        replayTagLbl.Bind(TextBlock.ForegroundProperty, replayTagLbl.GetResourceObservable("F2TextSecondaryBrush"));
        replayTargetLbl.FontSize = 12;
        replayTargetLbl.FontWeight = FontWeight.Medium;
        replayTargetLbl.Bind(TextBlock.ForegroundProperty, replayTargetLbl.GetResourceObservable("F2TextSecondaryBrush"));

        var inputGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            ColumnSpacing = 14
        };
        var tagStack = new StackPanel { Spacing = 4, Children = { replayTagLbl, replayTag } };
        var tgtStack = new StackPanel { Spacing = 4, Children = { replayTargetLbl, replayTarget } };
        inputGrid.Children.Add(tagStack);
        Grid.SetColumn(tgtStack, 1);
        inputGrid.Children.Add(tgtStack);

        replayTag.TextChanged += (_, _) => UpdateControls();
        replayTarget.TextChanged += (_, _) => UpdateControls();
        replayList.SelectionChanged += (_, _) =>
        {
            if (replayList.SelectedItem is RecordingRow rec) replayTag.Text = rec.Tag;
            UpdateControls();
        };

        var recBtn = Command("ReplayRecord", "", () => ReplayMutate(ReplayRecord),
            () => Editing && Has(MachineCapabilities.Replay) && Selected is { State: MachineState.Stopped, Live: true, Cpus: 1, Arch: Architecture.Amd64 });
        Fluent2Controls.StylePrimaryButton(recBtn);
        replayRecLbl = SetIconButton(recBtn, Fluent2Icons.Record, "mon.replay.record", accent: true);

        var stopBtn = Command("ReplayStop", "", () => ReplayMutate(ReplayStop),
            () => Editing && Has(MachineCapabilities.Replay) && Selected != null &&
                (replayList.SelectedItem is RecordingRow r ? r.State == RecordingState.Recording : !string.IsNullOrWhiteSpace(replayTag.Text)));
        Fluent2Controls.StyleSubtleButton(stopBtn);
        replayStopLbl = SetIconButton(stopBtn, Fluent2Icons.Stop, "mon.replay.stop", accent: false);

        var startBtn = Command("ReplayStart", "", () => ReplayMutate(ReplayStart),
            () => Editing && Has(MachineCapabilities.Replay) && Selected != null &&
                (replayList.SelectedItem is RecordingRow r ? r.State == RecordingState.Ready : !string.IsNullOrWhiteSpace(replayTag.Text)));
        Fluent2Controls.StyleSubtleButton(startBtn);
        replayStartLbl = SetIconButton(startBtn, Fluent2Icons.Play, "mon.replay.start", accent: false);

        var dropBtn = Command("ReplayDrop", "", () => ReplayMutate(ReplayDrop),
            () => Editing && Has(MachineCapabilities.Replay) && Selected != null &&
                (replayList.SelectedItem is RecordingRow r ? r.State != RecordingState.Recording : !string.IsNullOrWhiteSpace(replayTag.Text)));
        Fluent2Controls.StyleDangerButton(dropBtn);
        replayDropLbl = SetIconButton(dropBtn, Fluent2Icons.Trash, "mon.replay.drop", accent: false);

        replayList.MinHeight = 110;
        replayList.MaxHeight = 260;
        replayList.ItemTemplate = new FuncDataTemplate<RecordingRow>((row, _) => BuildRecordingItem(row));
        replayList.Bind(ListBox.BackgroundProperty, replayList.GetResourceObservable("F2CardAltBrush"));
        replayList.Bind(ListBox.BorderBrushProperty, replayList.GetResourceObservable("F2BorderBrush"));
        replayList.BorderThickness = new Thickness(1);
        replayList.CornerRadius = Fluent2Tokens.RadiusControl;

        replayEmptyText.FontSize = 12;
        replayEmptyText.HorizontalAlignment = HorizontalAlignment.Center;
        replayEmptyText.Bind(TextBlock.ForegroundProperty, replayEmptyText.GetResourceObservable("F2TextTertiaryBrush"));

        var card = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                Fluent2Controls.SectionHeader(replayTitleText),
                replayStateBar,
                replayHintText,
                inputGrid,
                Row(recBtn, stopBtn, startBtn, dropBtn),
                Fluent2Controls.Separator(),
                replayList,
                replayEmptyText
            }
        }, new Thickness(18, 16));

        return new StackPanel { Spacing = 12, Margin = new Thickness(0, 10, 0, 0), Children = { card } };
    }

    Control BuildRecordingItem(RecordingRow? row)
    {
        if (row is null) return new Border();
        var (tone, text) = row.State switch
        {
            RecordingState.Recording => (BadgeTone.Warning, L("录制中", "recording")),
            RecordingState.Ready => (BadgeTone.Success, L("就绪", "ready")),
            _ => (BadgeTone.Danger, L("失败", "failed"))
        };
        var tag = new TextBlock { Text = row.Tag, FontWeight = FontWeight.SemiBold, FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        tag.Bind(TextBlock.ForegroundProperty, tag.GetResourceObservable("F2TextPrimaryBrush"));
        var machine = new TextBlock
        {
            Text = row.Name,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center
        };
        machine.Bind(TextBlock.ForegroundProperty, machine.GetResourceObservable("F2TextSecondaryBrush"));
        var chip = Fluent2Controls.Chip(text, tone);
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 10, Margin = new Thickness(4, 3) };
        grid.Children.Add(tag);
        Grid.SetColumn(machine, 1);
        grid.Children.Add(machine);
        Grid.SetColumn(chip, 2);
        grid.Children.Add(chip);
        return grid;
    }

    static TabItem BuildSubTabItem(string iconPath, TextBlock label, Control content)
    {
        label.FontSize = 13;
        label.FontWeight = FontWeight.Medium;
        label.VerticalAlignment = VerticalAlignment.Center;
        var header = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Children = { Fluent2Icons.Icon(iconPath, 14, "F2TextSecondaryBrush"), label }
        };
        return new TabItem { Header = header, Content = content };
    }

    static void AddLabeledField(Grid grid, int row, int col, TextBlock label, TextBox input)
    {
        label.FontSize = 12;
        label.FontWeight = FontWeight.Medium;
        label.Bind(TextBlock.ForegroundProperty, label.GetResourceObservable("F2TextSecondaryBrush"));
        var stack = new StackPanel { Spacing = 4, Children = { label, input } };
        Grid.SetRow(stack, row);
        Grid.SetColumn(stack, col);
        grid.Children.Add(stack);
    }

    static TextBlock SetIconButton(Button btn, string iconPath, string textKey, bool accent)
    {
        var label = new TextBlock { Text = UiStrings.T(textKey), VerticalAlignment = VerticalAlignment.Center };
        btn.Content = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Children = { Fluent2Icons.Icon(iconPath, 14, accent ? "F2AccentTextBrush" : "F2TextPrimaryBrush"), label }
        };
        return label;
    }

    void LoadBudgetClicked()
    {
        if (Selected is not { } machine || connection?.Client is not { } client || !Has(MachineCapabilities.ResourceBudgets)) return;
        var key = machine.Key;
        var task = string.IsNullOrWhiteSpace(statsTask.Text) ? null : statsTask.Text.Trim();
        int rev = revision;
        _ = Run();
        async Task Run()
        {
            try
            {
                var b = await Read<Budget>(client, BudgetGet, new BudgetGetParams
                {
                    Name = key.Name,
                    ExpectedId = key.InstanceId,
                    TaskId = task
                }, context.Token);
                if (rev != revision) return;
                lastLoadedBudget = b;
                budgetCpu.Text = b.Limits.CpuTimeNs ?? "";
                budgetInsns.Text = b.Limits.RetiredInstructions ?? "";
                budgetMem.Text = b.Limits.MemoryBytes ?? "";
                budgetDisk.Text = b.Limits.DiskWriteBytes ?? "";
                budgetRx.Text = b.Limits.NetworkRxBytes ?? "";
                budgetTx.Text = b.Limits.NetworkTxBytes ?? "";
                budgetAction.SelectedIndex = b.Action == EventBudgetAction.Terminate ? 1 : 0;
                budgetStatusKind = "loaded";
                budgetStatusDetail = null;
                RenderBudgetState();
            }
            catch (ChrixRpcException e) when (e.Code == -32004)
            {
                if (rev != revision) return;
                lastLoadedBudget = null;
                budgetStatusKind = "none";
                budgetStatusDetail = null;
                RenderBudgetState();
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (rev != revision) return;
                budgetStatusKind = "error";
                budgetStatusDetail = Explain(e);
                RenderBudgetState();
            }
        }
    }

    void SetBudgetClicked()
    {
        if (Selected is not { } machine) return;
        if (!TryPositiveU64(budgetCpu, out var cpu) || !TryPositiveU64(budgetInsns, out var insns) ||
            !TryPositiveU64(budgetMem, out var mem) || !TryPositiveU64(budgetDisk, out var disk) ||
            !TryPositiveU64(budgetRx, out var rx) || !TryPositiveU64(budgetTx, out var tx))
        {
            feedback.Text = L("预算上限必须为正整数（留空表示不限制）。", "Budget limits must be positive integers (blank for unset).");
            return;
        }
        if (cpu is null && insns is null && mem is null && disk is null && rx is null && tx is null)
        {
            feedback.Text = L("请至少填写一项资源预算上限。", "Enter at least one resource budget limit.");
            return;
        }
        var key = machine.Key;
        var task = string.IsNullOrWhiteSpace(statsTask.Text) ? null : statsTask.Text.Trim();
        var action = budgetAction.SelectedIndex == 1 ? EventBudgetAction.Terminate : EventBudgetAction.Pause;
        var args = new BudgetSetParams
        {
            Name = key.Name,
            ExpectedId = key.InstanceId,
            TaskId = task,
            Action = action,
            Limits = new BudgetLimits
            {
                CpuTimeNs = cpu,
                RetiredInstructions = insns,
                MemoryBytes = mem,
                DiskWriteBytes = disk,
                NetworkRxBytes = rx,
                NetworkTxBytes = tx
            }
        };
        Operate(UiStrings.T("mon.budget.saved"), async (client, rev, token) =>
        {
            var saved = Decode<Budget>(await Mutate(client, BudgetSet, args, key, rev, token));
            if (rev == revision)
            {
                lastLoadedBudget = saved;
                budgetStatusKind = "saved";
                budgetStatusDetail = null;
                RenderBudgetState();
            }
        });
    }

    void ResumeBudgetClicked()
    {
        if (Selected is not { } machine) return;
        var key = machine.Key;
        var task = string.IsNullOrWhiteSpace(statsTask.Text) ? null : statsTask.Text.Trim();
        var args = new BudgetResumeParams { Name = key.Name, ExpectedId = key.InstanceId, TaskId = task };
        Operate(UiStrings.T("mon.budget.resumed"), async (client, rev, token) =>
        {
            _ = await Mutate(client, BudgetResume, args, key, rev, token);
            if (rev == revision)
            {
                budgetStatusKind = "resumed";
                budgetStatusDetail = null;
                RenderBudgetState();
            }
        });
    }

    void ClearBudgetClicked()
    {
        if (Selected is not { } machine) return;
        var key = machine.Key;
        var task = string.IsNullOrWhiteSpace(statsTask.Text) ? null : statsTask.Text.Trim();
        var args = new BudgetClearParams { Name = key.Name, ExpectedId = key.InstanceId, TaskId = task };
        Operate(UiStrings.T("mon.budget.cleared"), async (client, rev, token) =>
        {
            _ = await Mutate(client, BudgetClear, args, key, rev, token);
            if (rev == revision)
            {
                lastLoadedBudget = null;
                budgetCpu.Text = budgetInsns.Text = budgetMem.Text = budgetDisk.Text = budgetRx.Text = budgetTx.Text = "";
                budgetStatusKind = "cleared";
                budgetStatusDetail = null;
                RenderBudgetState();
            }
        });
    }

    void ReplayMutate(string method)
    {
        if (Selected is not { } machine) return;
        var key = machine.Key;
        var tag = (method != ReplayRecord && replayList.SelectedItem is RecordingRow rec ? rec.Tag : replayTag.Text)?.Trim();
        if (!ValidName(tag))
        {
            feedback.Text = L("请输入合规的录制标签（小写字母开头）。", "Enter a valid portable recording tag.");
            return;
        }
        if (method == ReplayStart)
        {
            var target = replayTarget.Text?.Trim();
            if (!ValidName(target) || target == key.Name)
            {
                feedback.Text = L("请输入新的回放目标机器名称。", "Enter a new machine name for the replay target.");
                return;
            }
            Operate(L($"已创建回放目标机器 {target}。", $"Replay target machine {target} created."), async (client, rev, token) =>
            {
                var made = Identity(Decode<Machine>(await Mutate(client, ReplayStart,
                    new ReplayStartParams { Name = key.Name, ExpectedId = key.InstanceId, Tag = tag!, Target = target! }, key, rev, token)));
                if (rev == revision && made.Name != target) throw new JsonException("Unexpected replay target identity.");
            });
            return;
        }
        object payload = method switch
        {
            ReplayRecord => new ReplayRecordParams { Name = key.Name, ExpectedId = key.InstanceId, Tag = tag! },
            ReplayStop => new ReplayStopParams { Name = key.Name, ExpectedId = key.InstanceId, Tag = tag! },
            _ => new ReplayDropParams { Name = key.Name, ExpectedId = key.InstanceId, Tag = tag! }
        };
        string msg = method switch
        {
            ReplayRecord => L($"已开始录制 {tag}。", $"Recording {tag} started."),
            ReplayStop => L($"已停止录制 {tag}。", $"Recording {tag} stopped."),
            _ => L($"已删除录制 {tag}。", $"Recording {tag} removed.")
        };
        Operate(msg, async (client, rev, token) => _ = await Mutate(client, method, payload, key, rev, token));
    }

    Control BuildDocker(DockerMode mode)
    {
        var ui = mode == DockerMode.Engine ? engine : isolated;
        ui.All.IsCheckedChanged += (_, _) => { ui.ClearRows(resetLoaded: false); RenderDockerStatus(ui); Wake(); };
        ui.List.SelectionChanged += (_, _) => UpdateControls();

        // Header card
        var iconBox = new Border
        {
            Width = 40,
            Height = 40,
            CornerRadius = Fluent2Tokens.RadiusCard,
            VerticalAlignment = VerticalAlignment.Center,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Docker, 22)
        };
        iconBox.Bind(Border.BackgroundProperty, iconBox.GetResourceObservable("F2AccentSubtleBrush"));

        ui.HeadingText = new TextBlock
        {
            FontSize = 19,
            FontWeight = FontWeight.SemiBold,
            FontFamily = new FontFamily(Fluent2Tokens.FontDisplay)
        };
        ui.HeadingText.Bind(TextBlock.ForegroundProperty, ui.HeadingText.GetResourceObservable("F2TextPrimaryBrush"));
        ui.SubtitleText = new TextBlock { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
        ui.SubtitleText.Bind(TextBlock.ForegroundProperty, ui.SubtitleText.GetResourceObservable("F2TextSecondaryBrush"));

        (ui.AdvertisedPill, ui.AdvertisedDot, ui.AdvertisedLabel) = Fluent2Controls.StatusPill(L("等待中", "Pending"), BadgeTone.Neutral);

        var headerGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 12 };
        headerGrid.Children.Add(iconBox);
        var headText = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { ui.HeadingText, ui.SubtitleText } };
        Grid.SetColumn(headText, 1);
        headerGrid.Children.Add(headText);

        ui.StatusBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, ui.Status, BadgeTone.Info);

        var dockerStrip = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        dockerStrip.Children.Add(ui.StatusBar);
        Grid.SetColumn(ui.AdvertisedPill, 1);
        dockerStrip.Children.Add(ui.AdvertisedPill);
        var headerCard = Fluent2Controls.Card(dockerStrip, new Thickness(14, 10));

        // Endpoint discovery & copyable CLI snippets card (strictly read-only — never mutates host context!)
        ui.EndpointTitle = new TextBlock();
        ui.ContextLabel = new TextBlock { FontSize = 11.5, FontWeight = FontWeight.Medium };
        ui.ContextChip = new Border { CornerRadius = Fluent2Tokens.RadiusControl, Padding = new Thickness(8, 3), Child = ui.ContextLabel };
        Fluent2Controls.ApplyBadgeTone(ui.ContextChip, null, ui.ContextLabel, BadgeTone.Accent);
        ui.ContextChip.IsVisible = false;

        ui.EndpointValue = new TextBlock
        {
            Text = "—",
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 12.5,
            VerticalAlignment = VerticalAlignment.Center
        };
        ui.EndpointValue.Bind(TextBlock.ForegroundProperty, ui.EndpointValue.GetResourceObservable("F2TextPrimaryBrush"));

        ui.HostCmdText = CreateMonoSnippet();
        ui.EnvCmdText = CreateMonoSnippet();
        ui.CopyHostBtn = new Button { Name = ui.Id + "CopyHostCmd", Padding = new Thickness(10, 5), IsEnabled = false };
        Fluent2Controls.StyleSubtleButton(ui.CopyHostBtn);
        ui.CopyHostLabel = SetIconButton(ui.CopyHostBtn, Fluent2Icons.Copy, "common.copy", accent: false);
        ui.CopyHostBtn.Click += (_, _) => { if (ui.LastEndpoint is { } ep) _ = CopySnippetAsync($"docker --host {ep} ps"); };

        ui.CopyEnvBtn = new Button { Name = ui.Id + "CopyEnvCmd", Padding = new Thickness(10, 5), IsEnabled = false };
        Fluent2Controls.StyleSubtleButton(ui.CopyEnvBtn);
        ui.CopyEnvLabel = SetIconButton(ui.CopyEnvBtn, Fluent2Icons.Copy, "common.copy", accent: false);
        ui.CopyEnvBtn.Click += (_, _) => { if (ui.LastEndpoint is { } ep) _ = CopySnippetAsync($"$env:DOCKER_HOST = \"{ep}\""); };

        ui.SnippetPanel = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusControl,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 10),
            IsVisible = false,
            Child = new StackPanel
            {
                Spacing = 8,
                Children =
                {
                    SnippetRow(ui.HostCmdText, ui.CopyHostBtn),
                    SnippetRow(ui.EnvCmdText, ui.CopyEnvBtn)
                }
            }
        };
        ui.SnippetPanel.Bind(Border.BackgroundProperty, ui.SnippetPanel.GetResourceObservable("F2CardAltBrush"));
        ui.SnippetPanel.Bind(Border.BorderBrushProperty, ui.SnippetPanel.GetResourceObservable("F2BorderBrush"));

        ui.NoteText = new TextBlock { FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
        ui.NoteText.Bind(TextBlock.ForegroundProperty, ui.NoteText.GetResourceObservable("F2TextTertiaryBrush"));

        var endpointCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Fluent2Controls.SectionHeader(ui.EndpointTitle, ui.ContextChip),
                ui.EndpointValue,
                ui.SnippetPanel,
                ui.NoteText
            }
        }, new Thickness(18, 14));

        // Toolbar + Container list card
        (ui.CountPill, _, ui.CountLabel) = Fluent2Controls.StatusPill("0", BadgeTone.Neutral);
        var toolbar = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 10 };
        toolbar.Children.Add(ui.All);
        var rightActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        if (mode == DockerMode.Isolated)
        {
            var markReady = Command("MarkTemplateReady", "", () =>
            {
                if (ui.List.SelectedItem is not DockerContainerRow row || string.IsNullOrEmpty(row.ContainerId)) return;
                Operate(UiStrings.T("docker.marked_ready"), async (client, rev, token) =>
                    _ = await Mutate(client, DockerTemplateMarkReady,
                        new DockerTemplateMarkReadyParams { ContainerId = row.ContainerId }, null, rev, token));
            }, () => Editing && Has(DockerCapability(DockerMode.Isolated)) && ui.List.SelectedItem is DockerContainerRow);
            Fluent2Controls.StylePrimaryButton(markReady);
            ui.MarkReadyLabel = SetIconButton(markReady, Fluent2Icons.Check, "docker.mark_ready", accent: true);
            rightActions.Children.Add(markReady);
        }
        rightActions.Children.Add(ui.CountPill);
        Grid.SetColumn(rightActions, 2);
        toolbar.Children.Add(rightActions);

        ui.List.MinHeight = 140;
        ui.List.MaxHeight = 360;
        ui.List.ItemTemplate = new FuncDataTemplate<DockerContainerRow>((row, _) => BuildContainerItem(row));
        ui.List.Bind(ListBox.BackgroundProperty, ui.List.GetResourceObservable("F2CardAltBrush"));
        ui.List.Bind(ListBox.BorderBrushProperty, ui.List.GetResourceObservable("F2BorderBrush"));
        ui.List.BorderThickness = new Thickness(1);
        ui.List.CornerRadius = Fluent2Tokens.RadiusControl;

        ui.EmptyHint = new TextBlock
        {
            FontSize = 12,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 8, 0, 2)
        };
        ui.EmptyHint.Bind(TextBlock.ForegroundProperty, ui.EmptyHint.GetResourceObservable("F2TextTertiaryBrush"));

        var listCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children = { toolbar, Fluent2Controls.Separator(), ui.List, ui.EmptyHint }
        }, new Thickness(18, 14));

        UpdateDockerLocale(ui);
        return Scroll(new StackPanel { Spacing = 14, Children = { headerCard, endpointCard, listCard } });
    }

    static TextBlock CreateMonoSnippet()
    {
        var tb = new TextBlock
        {
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        tb.Bind(TextBlock.ForegroundProperty, tb.GetResourceObservable("F2TextPrimaryBrush"));
        return tb;
    }

    static Grid SnippetRow(TextBlock cmd, Button copyBtn)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        g.Children.Add(cmd);
        Grid.SetColumn(copyBtn, 1);
        g.Children.Add(copyBtn);
        return g;
    }

    Control BuildContainerItem(DockerContainerRow? row)
    {
        if (row is null) return new Border();
        string lower = row.State.ToLowerInvariant();
        BadgeTone stateTone = lower.Contains("running") ? BadgeTone.Success
            : lower.Contains("paused") ? BadgeTone.Warning
            : lower.Contains("dead") ? BadgeTone.Danger
            : BadgeTone.Neutral;

        var name = new TextBlock
        {
            Text = row.Names,
            FontWeight = FontWeight.SemiBold,
            FontSize = 13,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center
        };
        name.Bind(TextBlock.ForegroundProperty, name.GetResourceObservable("F2TextPrimaryBrush"));

        var image = new TextBlock
        {
            Text = row.Image,
            FontSize = 12,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center
        };
        image.Bind(TextBlock.ForegroundProperty, image.GetResourceObservable("F2TextSecondaryBrush"));

        var idText = new TextBlock
        {
            Text = Display(row.ContainerId, 12),
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            FontSize = 11.5
        };
        idText.Bind(TextBlock.ForegroundProperty, idText.GetResourceObservable("F2TextSecondaryBrush"));
        var idChip = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusControl,
            Padding = new Thickness(7, 2),
            VerticalAlignment = VerticalAlignment.Center,
            Child = idText
        };
        idChip.Bind(Border.BackgroundProperty, idChip.GetResourceObservable("F2NeutralBgBrush"));

        var stateChip = Fluent2Controls.Chip(row.State, stateTone);
        stateChip.VerticalAlignment = VerticalAlignment.Center;

        var trailing = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        if (row.MachineName is { } mn) trailing.Children.Add(Fluent2Controls.Chip(mn, BadgeTone.Accent));
        trailing.Children.Add(idChip);
        trailing.Children.Add(stateChip);

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12, Margin = new Thickness(4, 4) };
        var left = new StackPanel { Spacing = 2, Children = { name, image } };
        grid.Children.Add(left);
        Grid.SetColumn(trailing, 1);
        grid.Children.Add(trailing);
        return grid;
    }

    async Task CopySnippetAsync(string text)
    {
        try
        {
            var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
            if (clipboard is not null)
            {
                await clipboard.SetTextAsync(text);
                feedback.Text = UiStrings.T("common.copied");
            }
        }
        catch (Exception e) when (Recoverable(e)) { }
    }

    static string DockerCapability(DockerMode mode) =>
        mode == DockerMode.Engine ? MachineCapabilities.DockerEngine : MachineCapabilities.DockerIsolated;

    async Task LoadDocker(MachineClient client, DockerMode mode, int rev, CancellationToken token)
    {
        var ui = mode == DockerMode.Engine ? engine : isolated;
        var page = mode == DockerMode.Engine ? Page.Engine : Page.Isolated;
        if (!client.Supports(DockerCapability(mode)))
        {
            ui.ClearRows();
            ui.LastCapable = false;
            ui.LastLoaded = true;
            RenderDockerStatus(ui);
            return;
        }
        ui.LastCapable = true;
        bool all = ui.All.IsChecked == true;
        var endpoints = await Read<Chrix.Sdk.Generated.DockerEndpoints>(client, MachineMethods.DockerEndpoints, null, token);
        var result = await ReadPages<DockerContainer>(client, DockerContainers, cursor => new DockerContainersParams
            { Mode = mode, All = all, Cursor = cursor, Limit = 64 }, json =>
            { var list = Decode<DockerContainerList>(json); return (list.Containers, list.Cursor); }, token);
        if (!IsCurrent(client, page, rev, token) || all != (ui.All.IsChecked == true)) return;

        var names = catalog.Where(x => Visible(x.Key)).Select(x => x.Key.Name).ToHashSet(StringComparer.Ordinal);
        var rows = result.Items.Where(c => IsFullView || (c.Name != null && names.Contains(c.Name)))
            .Select(c => new DockerContainerRow(
                c.ContainerId,
                Display(string.Join(", ", c.Names), 110),
                Display(c.State, 40),
                Display(c.Image, 96),
                c.Name is null ? null : Display(c.Name, 40)))
            .ToArray();
        var prevSelectedId = (ui.List.SelectedItem as DockerContainerRow)?.ContainerId;
        SetItems(ui.List, rows);
        if (prevSelectedId is not null)
            ui.List.SelectedItem = ((IEnumerable<DockerContainerRow>)ui.List.ItemsSource!).FirstOrDefault(r => r.ContainerId == prevSelectedId);

        var ep = endpoints.Endpoints.FirstOrDefault(e => e.Mode == mode);
        ui.LastLoaded = true;
        ui.LastAdvertised = ep is not null;
        ui.LastEndpoint = ep?.Endpoint;
        ui.LastContextName = ep is null ? null : (ep.ContextName == DockerEndpointContextName.ChrixEngine ? "chrix-engine" : "chrix");
        ui.LastCount = rows.Length;
        ui.LastMore = result.More;
        ui.LastError = null;
        RenderDockerStatus(ui);
        UpdateControls();
    }

    async Task LoadStatistics(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        var key = machine?.Key;
        if (key == null)
        {
            statsStateKind = "select";
            statsStateDetail = null;
            lastMetrics = null;
            RenderStatsText();
            UpdateKpiTiles(null);
            return;
        }
        var task = statsTask.Text?.Trim();
        string run = "";
        MetricsResult? fetched = null;
        if (!client.Supports(MachineCapabilities.ResourceBudgets))
        {
            statsStateKind = "unavail";
            statsStateDetail = null;
        }
        else
        {
            try
            {
                var metrics = await Read<MetricsResult>(client, MetricsGet,
                    new MetricsGetParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                if (metrics.Name != key.Name || !ValidId(metrics.RunId)) throw new JsonException("Invalid metrics identity.");
                run = metrics.RunId;
                if (!string.IsNullOrEmpty(task))
                {
                    var scoped = await Read<MetricsResult>(client, MetricsGet,
                        new MetricsGetParams { Name = key.Name, ExpectedId = key.InstanceId, TaskId = task }, token);
                    if (scoped.Name != key.Name || scoped.RunId != run || scoped.Sample.TaskId != task)
                        throw new JsonException("Metrics scope changed during read.");
                    metrics = scoped;
                }
                fetched = metrics;
                statsStateKind = "ok";
                statsStateDetail = null;
            }
            catch (ChrixRpcException e)
            {
                statsStateKind = "error";
                statsStateDetail = Explain(e);
            }
        }
        if (!IsCurrent(client, Page.Statistics, rev, token) || task != statsTask.Text?.Trim()) return;

        lastMetrics = fetched;
        RenderStatsText();
        if (fetched is not null)
        {
            string scopeKey = $"{key.InstanceId}:{run}:{task ?? ""}";
            PushTelemetrySample(scopeKey, fetched);
        }
        else UpdateKpiTiles(null);

        // Optional Replay tab refresh when user opens tab 2
        if (statsTabs.SelectedIndex == 2) await LoadReplayListAsync(client, key, rev, token);

        if (!client.Supports(MachineCapabilities.Events))
        {
            eventStateKind = "unavail";
            eventStateDetail = null;
            RenderEventSummary();
            return;
        }
        // Run identity is optional for the daemon-wide operator's name history, but
        // mandatory for narrow workspace views: old same-name instances are not attributed to this one.
        if (!IsFullView && run.Length == 0)
        {
            ResetActivity();
            eventStateKind = "no_run";
            eventStateDetail = null;
            RenderEventSummary();
            return;
        }
        if (activityRun != run) { ResetActivity(); activityRun = run; }
        var query = new EventQueryParams
        {
            Name = key.Name,
            After = activityCursor,
            Limit = 32,
            Kinds = client.Supports(MachineCapabilities.ResourceBudgets)
                ? [EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost, EventKind.BudgetExceeded, EventKind.BudgetUnavailable]
                : [EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost]
        };
        JsonElement page;
        try { page = await Read<JsonElement>(client, EventsQuery, query, token); }
        catch (ChrixRpcException e) when (e.Code == -32602 && activityCursor is not null)
        {
            if (IsCurrent(client, Page.Statistics, rev, token))
            {
                ResetActivity();
                gapNotice = L("事件日志游标失效，正在重新加载保留历史。", "Journal cursor invalid; reloading retained history.");
                RenderEventSummary();
                Wake();
            }
            return;
        }
        if (!IsCurrent(client, Page.Statistics, rev, token)) return;
        activityCursor = Decode<EventCursor>(page.GetProperty("next"));
        foreach (var item in page.GetProperty("items").EnumerateArray())
        {
            string? kind = GetString(item, "kind");
            if (kind == "stream.gap")
            {
                gapNotice = L(
                    "事件日志报告存在缺口；下方历史不完整，机器状态独立对账。",
                    "Event journal reported a gap. History below is incomplete; machine state is reconciled independently.");
                continue;
            }
            if (run.Length != 0 && GetString(item, "runId") != run) continue;
            if (kind is not ("exec.started" or "exec.exited" or "exec.lost" or "budget.exceeded" or "budget.unavailable")) continue;
            var data = item.GetProperty("data");
            var id = GetString(data, "executionId");
            int? exit = data.TryGetProperty("exit", out var code) && code.TryGetInt32(out int value) ? value : null;
            var time = item.GetProperty("timeUnixMs").GetInt64();
            var stamp = time is >= 0 and <= 253402300799999L
                ? DateTimeOffset.FromUnixTimeMilliseconds(time).ToString("HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)
                : "—";
            if (activityRows.Count == 80) activityRows.Dequeue();
            activityRows.Enqueue(new ActivityRow(stamp, kind, id is null ? null : Display(id, 32), exit));
        }
        lastEventHasRun = run.Length != 0;
        eventStateKind = "ok";
        eventStateDetail = null;
        RenderActivity();
        RenderEventSummary();
        if (page.GetProperty("hasMore").GetBoolean()) Wake();
    }

    async Task LoadReplayListAsync(MachineClient client, ChrixMachineIdentity key, int rev, CancellationToken token)
    {
        if (!client.Supports(MachineCapabilities.Replay))
        {
            SetItems(replayList, Array.Empty<RecordingRow>());
            lastReplayCount = 0;
            lastReplayMore = false;
            replayStatusKind = "unavail";
            replayStatusDetail = null;
            RenderReplayState();
            return;
        }
        try
        {
            var result = await ReadPages<Recording>(client, ReplayList, cursor => new ReplayListParams
                { Name = key.Name, ExpectedId = key.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                { var list = Decode<RecordingList>(json); return (list.Recordings, list.Cursor); }, token);
            if (!IsCurrent(client, Page.Statistics, rev, token)) return;
            var prevTag = (replayList.SelectedItem as RecordingRow)?.Tag;
            var rows = result.Items.Select(r => new RecordingRow(r.Name, Display(r.Tag, 40), r.State, ChrixUiPreferences.IsChinese)).ToArray();
            SetItems(replayList, rows);
            if (prevTag is not null)
                replayList.SelectedItem = ((IEnumerable<RecordingRow>)replayList.ItemsSource!).FirstOrDefault(r => r.Tag == prevTag);
            lastReplayCount = rows.Length;
            lastReplayMore = result.More;
            replayStatusKind = "loaded";
            replayStatusDetail = null;
            RenderReplayState();
            UpdateControls();
        }
        catch (ChrixRpcException e)
        {
            if (!IsCurrent(client, Page.Statistics, rev, token)) return;
            replayStatusKind = "error";
            replayStatusDetail = Explain(e);
            RenderReplayState();
        }
    }

    void PushTelemetrySample(string scopeKey, MetricsResult metrics)
    {
        if (prevCounterScope != scopeKey)
        {
            foreach (var s in sparklines) s.Clear();
            prevCounters = null;
            prevCounterScope = scopeKey;
        }
        var c = metrics.Sample.Counters;
        var cur = new CounterSnapshot(
            ParseU64(c.CpuTimeNs),
            ParseU64(c.RetiredInstructions),
            ParseU64(c.MemoryBytes),
            ParseU64(c.DiskWriteBytes),
            ParseU64(c.NetworkRxBytes),
            ParseU64(c.NetworkTxBytes));

        if (prevCounters is { } prev)
        {
            sparklines[0].Push(cur.Cpu >= prev.Cpu ? cur.Cpu - prev.Cpu : cur.Cpu);
            sparklines[1].Push(cur.Insns >= prev.Insns ? cur.Insns - prev.Insns : cur.Insns);
            sparklines[2].Push(cur.Mem);
            sparklines[3].Push(cur.Disk >= prev.Disk ? cur.Disk - prev.Disk : cur.Disk);
            ulong netCur = cur.Rx + cur.Tx;
            ulong netPrev = prev.Rx + prev.Tx;
            sparklines[4].Push(netCur >= netPrev ? netCur - netPrev : netCur);
        }
        else
        {
            sparklines[0].Push(cur.Cpu);
            sparklines[1].Push(cur.Insns);
            sparklines[2].Push(cur.Mem);
            sparklines[3].Push(cur.Disk);
            sparklines[4].Push(cur.Rx + cur.Tx);
        }
        prevCounters = cur;
        UpdateKpiTiles(cur);
    }

    void UpdateKpiTiles(CounterSnapshot? cur)
    {
        if (kpiValues.Length != 5) return;
        if (cur is null)
        {
            for (int i = 0; i < 5; i++) { kpiValues[i].Text = "—"; kpiHints[i].Text = ""; }
            return;
        }
        kpiValues[0].Text = FormatDurationNs(cur.Cpu);
        kpiHints[0].Text = $"{cur.Cpu.ToString(CultureInfo.InvariantCulture)} ns";
        kpiValues[1].Text = FormatCompactCount(cur.Insns);
        kpiHints[1].Text = cur.Insns.ToString(CultureInfo.InvariantCulture);
        kpiValues[2].Text = FormatBytes(cur.Mem);
        kpiHints[2].Text = $"{cur.Mem.ToString(CultureInfo.InvariantCulture)} B";
        kpiValues[3].Text = FormatBytes(cur.Disk);
        kpiHints[3].Text = $"{cur.Disk.ToString(CultureInfo.InvariantCulture)} B";
        kpiValues[4].Text = FormatBytes(cur.Rx + cur.Tx);
        kpiHints[4].Text = $"RX {FormatBytes(cur.Rx)} · TX {FormatBytes(cur.Tx)}";
    }

    void RenderStatsText()
    {
        var task = statsTask.Text?.Trim();
        bool hasTask = !string.IsNullOrEmpty(task);
        monScopeLabel.Text = hasTask ? L($"任务：{Display(task, 24)}", $"Task: {Display(task, 24)}") : L("整机范围", "Machine scope");
        if (monSummaryScopeLabel is not null && monSummaryScopePill is not null)
        {
            monSummaryScopeLabel.Text = lastMetrics is { } m
                ? $"{m.Sample.Scope} · {Counter(m.Sample.ElapsedMs)} ms"
                : hasTask ? L("任务", "task") : L("整机", "machine");
        }
        if (monStatusBar is not null && monStatusLabel is not null)
        {
            (string text, BadgeTone tone) = statsStateKind switch
            {
                "ok" => (L("采样正常", "Live sample"), BadgeTone.Success),
                "refreshing" => (L("刷新中…", "Refreshing…"), BadgeTone.Info),
                "unavail" => (L("不可用", "Unavailable"), BadgeTone.Warning),
                "error" => (L("采样失败", "Error"), BadgeTone.Danger),
                _ => (L("未选择机器", "Idle"), BadgeTone.Neutral)
            };
            monStatusLabel.Text = text;
            Fluent2Controls.ApplyBadgeTone(monStatusBar, monStatusDot, monStatusLabel, tone);
        }
        statsSummary.Text = statsStateKind switch
        {
            "ok" when lastMetrics is { } metrics => FormatSummary(metrics),
            "refreshing" => L("正在刷新计数器…", "Refreshing counters…"),
            "unavail" => UiStrings.T("mon.no_counters"),
            "error" => $"{statsStateDetail ?? UiStrings.T("err.invalid_response")} {L("暂无当前采样。", "No current sample.")}",
            _ => L("请选择一台机器以读取当前计数器。", "Select a machine to read current counters.")
        };
    }

    static string FormatSummary(MetricsResult metrics)
    {
        var c = metrics.Sample.Counters;
        if (ChrixUiPreferences.IsChinese)
        {
            return $"范围：{metrics.Sample.Scope} · 已耗时 {Counter(metrics.Sample.ElapsedMs)} ms\n" +
                   $"CPU 时间：{Counter(c.CpuTimeNs)} ns · 已退休用户指令：{Counter(c.RetiredInstructions)}\n" +
                   $"核算内存：{Counter(c.MemoryBytes)} B · 虚拟磁盘写入：{Counter(c.DiskWriteBytes)} B\n" +
                   $"网络 RX：{Counter(c.NetworkRxBytes)} B · TX：{Counter(c.NetworkTxBytes)} B";
        }
        return $"{metrics.Sample.Scope} · elapsed {Counter(metrics.Sample.ElapsedMs)} ms\n" +
               $"CPU time: {Counter(c.CpuTimeNs)} ns · retired user instructions: {Counter(c.RetiredInstructions)}\n" +
               $"Accounted memory: {Counter(c.MemoryBytes)} B · virtual disk writes: {Counter(c.DiskWriteBytes)} B\n" +
               $"Network RX: {Counter(c.NetworkRxBytes)} B · TX: {Counter(c.NetworkTxBytes)} B";
    }

    void RenderEventSummary()
    {
        BadgeTone tone = BadgeTone.Info;
        string text;
        switch (eventStateKind)
        {
            case "unavail":
                text = UiStrings.T("mon.no_events");
                tone = BadgeTone.Warning;
                break;
            case "no_run":
                text = UiStrings.T("mon.no_verified_run");
                tone = BadgeTone.Warning;
                break;
            case "error":
                text = eventStateDetail ?? UiStrings.T("err.invalid_response");
                tone = BadgeTone.Danger;
                break;
            case "ok":
                text = (lastEventHasRun
                    ? L("当前已验证运行世代的保留事件历史。", "Retained history for the verified run.")
                    : L("按机器名查询的保留历史（可能含早期同名实例）。", "Retained history by name; may include earlier registrations.")) +
                    (gapNotice is null ? "" : " " + gapNotice);
                tone = gapNotice is null ? BadgeTone.Success : BadgeTone.Warning;
                break;
            default:
                text = UiStrings.T("mon.activity_waiting");
                tone = BadgeTone.Info;
                break;
        }
        eventSummary.Text = text;
        if (monActivityBar is not null) Fluent2Controls.SetInfoBarTone(monActivityBar, tone);
    }

    void RenderActivity()
    {
        string filter = eventsFilter.Text?.Trim() ?? "";
        var all = activityRows.Reverse();
        var filtered = string.IsNullOrEmpty(filter)
            ? all.ToArray()
            : all.Where(r => r.Kind.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                             (r.Id?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
                             r.Stamp.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToArray();
        SetItems(activity, filtered);
        monActivityCountLabel.Text = filtered.Length.ToString(CultureInfo.InvariantCulture);
        if (monActivityCountPill is not null)
            Fluent2Controls.ApplyBadgeTone(monActivityCountPill, null, monActivityCountLabel, filtered.Length > 0 ? BadgeTone.Accent : BadgeTone.Neutral);
        monActivityEmpty.IsVisible = filtered.Length == 0;
        monActivityEmpty.Text = activityRows.Count == 0
            ? L("暂无执行或预算事件。", "No execution or budget events yet.")
            : L("当前筛选条件下无匹配事件。", "No events match the current filter.");
    }

    void UpdateBudgetScopeLabel()
    {
        var task = statsTask.Text?.Trim();
        budgetScopeText.Text = string.IsNullOrEmpty(task)
            ? L("整机预算", "Machine budget")
            : L($"任务预算：{Display(task, 24)}", $"Task budget: {Display(task, 24)}");
    }

    void RenderBudgetState()
    {
        UpdateBudgetScopeLabel();
        BadgeTone tone = BadgeTone.Info;
        string text;
        if (!Has(MachineCapabilities.ResourceBudgets) && connection?.Client is not null)
        {
            text = UiStrings.T("mon.no_counters");
            tone = BadgeTone.Warning;
        }
        else
        {
            (text, tone) = budgetStatusKind switch
            {
                "loaded" when lastLoadedBudget is { } b => (L($"已读取预算（版本 {b.BudgetRevision} · 动作：{b.Action}）。", $"Loaded budget (rev {b.BudgetRevision} · action: {b.Action})."), BadgeTone.Success),
                "saved" when lastLoadedBudget is { } b => (L($"已应用预算（版本 {b.BudgetRevision} · 动作：{b.Action}）。", $"Budget applied (rev {b.BudgetRevision} · action: {b.Action})."), BadgeTone.Success),
                "none" => (L("当前作用域尚未配置资源预算。", "No budget configured for this scope."), BadgeTone.Neutral),
                "cleared" => (UiStrings.T("mon.budget.cleared"), BadgeTone.Info),
                "resumed" => (UiStrings.T("mon.budget.resumed"), BadgeTone.Success),
                "error" => (budgetStatusDetail ?? UiStrings.T("err.invalid_response"), BadgeTone.Danger),
                _ => (L("留空项表示不限制；点击“读取预算”可加载守护进程当前设置。", "Blank fields remain unset. Click Load budget to read current daemon limits."), BadgeTone.Info)
            };
        }
        budgetState.Text = text;
        if (budgetStateBar is not null) Fluent2Controls.SetInfoBarTone(budgetStateBar, tone);
    }

    void RenderReplayState()
    {
        BadgeTone tone = BadgeTone.Info;
        string text;
        if (replayStatusKind == "unavail" || (!Has(MachineCapabilities.Replay) && connection?.Client is not null))
        {
            text = UiStrings.T("mon.replay.unavail");
            tone = BadgeTone.Warning;
        }
        else if (replayStatusKind == "error")
        {
            text = replayStatusDetail ?? UiStrings.T("err.invalid_response");
            tone = BadgeTone.Danger;
        }
        else if (replayStatusKind == "loaded")
        {
            text = PageCount(lastReplayCount, L("条录制", "recording(s)"), lastReplayMore);
            tone = lastReplayCount > 0 ? BadgeTone.Success : BadgeTone.Info;
        }
        else
        {
            text = L("选择机器并打开此标签页以查看确定性录制。", "Select a machine and view this tab to inspect recordings.");
        }
        replayState.Text = text;
        if (replayStateBar is not null) Fluent2Controls.SetInfoBarTone(replayStateBar, tone);
        replayEmptyText.IsVisible = lastReplayCount == 0;
        replayEmptyText.Text = L("暂无确定性录制。", "No recordings yet.");
    }

    void RenderDockerStatus(DockerPage ui)
    {
        if (ui.StatusBar is null) return;
        if (!ui.LastLoaded && ui.LastCapable && ui.LastError is null)
        {
            ui.Status.Text = UiStrings.T("common.connecting");
            Fluent2Controls.SetInfoBarTone(ui.StatusBar, BadgeTone.Info);
            ui.AdvertisedLabel.Text = L("等待中", "Pending");
            Fluent2Controls.ApplyBadgeTone(ui.AdvertisedPill, ui.AdvertisedDot, ui.AdvertisedLabel, BadgeTone.Neutral);
            ui.EndpointValue.Text = "—";
            ui.ContextChip.IsVisible = false;
            ui.SnippetPanel.IsVisible = false;
            ui.CopyHostBtn.IsEnabled = ui.CopyEnvBtn.IsEnabled = false;
            ui.CountLabel.Text = "0";
            ui.EmptyHint.IsVisible = false;
            return;
        }
        if (!ui.LastCapable)
        {
            ui.Status.Text = UiStrings.T("docker.unavailable");
            Fluent2Controls.SetInfoBarTone(ui.StatusBar, BadgeTone.Warning);
            ui.AdvertisedLabel.Text = L("不可用", "Unavailable");
            Fluent2Controls.ApplyBadgeTone(ui.AdvertisedPill, ui.AdvertisedDot, ui.AdvertisedLabel, BadgeTone.Warning);
            ui.EndpointValue.Text = "—";
            ui.ContextChip.IsVisible = false;
            ui.SnippetPanel.IsVisible = false;
            ui.CopyHostBtn.IsEnabled = ui.CopyEnvBtn.IsEnabled = false;
            ui.CountLabel.Text = "0";
            ui.EmptyHint.IsVisible = false;
            return;
        }
        if (ui.LastError is { } err)
        {
            ui.Status.Text = err;
            Fluent2Controls.SetInfoBarTone(ui.StatusBar, BadgeTone.Danger);
            ui.AdvertisedLabel.Text = L("异常", "Error");
            Fluent2Controls.ApplyBadgeTone(ui.AdvertisedPill, ui.AdvertisedDot, ui.AdvertisedLabel, BadgeTone.Danger);
            ui.SnippetPanel.IsVisible = false;
            ui.CopyHostBtn.IsEnabled = ui.CopyEnvBtn.IsEnabled = false;
            ui.CountLabel.Text = "0";
            ui.EmptyHint.IsVisible = false;
            return;
        }
        bool hasEp = ui.LastAdvertised && ui.LastEndpoint is not null;
        ui.AdvertisedLabel.Text = hasEp ? L("已宣称", "Advertised") : L("未宣称", "Not advertised");
        Fluent2Controls.ApplyBadgeTone(ui.AdvertisedPill, ui.AdvertisedDot, ui.AdvertisedLabel, hasEp ? BadgeTone.Success : BadgeTone.Warning);
        ui.EndpointValue.Text = ui.LastEndpoint ?? L("守护进程当前未宣称端点。", "Endpoint not currently advertised.");
        ui.ContextChip.IsVisible = ui.LastContextName is not null;
        ui.ContextLabel.Text = ui.LastContextName ?? "";
        ui.SnippetPanel.IsVisible = hasEp;
        ui.CopyHostBtn.IsEnabled = ui.CopyEnvBtn.IsEnabled = hasEp;
        if (hasEp && ui.LastEndpoint is { } ep)
        {
            ui.HostCmdText.Text = $"docker --host {ep} ps";
            ui.EnvCmdText.Text = $"$env:DOCKER_HOST = \"{ep}\"";
        }
        ui.CountLabel.Text = ui.LastCount.ToString(CultureInfo.InvariantCulture);
        Fluent2Controls.ApplyBadgeTone(ui.CountPill, null, ui.CountLabel, ui.LastCount > 0 ? BadgeTone.Accent : BadgeTone.Neutral);
        ui.EmptyHint.IsVisible = ui.LastCount == 0;
        ui.EmptyHint.Text = L("当前没有可见容器。", "No visible containers.");

        string advText = ui.LastAdvertised ? UiStrings.T("docker.advertised") : UiStrings.T("docker.not_advertised");
        string countText = ChrixUiPreferences.IsChinese
            ? UiStrings.F(ui.LastMore ? "common.page_count_more" : "common.page_count", ui.LastCount, "个可见容器")
            : PageCount(ui.LastCount, "visible container(s)", ui.LastMore);
        ui.Status.Text = $"{advText} {countText}{(IsFullView ? "" : UiStrings.T("docker.unattributed"))}";
        Fluent2Controls.SetInfoBarTone(ui.StatusBar, ui.LastAdvertised ? BadgeTone.Success : BadgeTone.Warning);
    }

    void ResetActivity()
    {
        activityCursor = null;
        activityRun = gapNotice = null;
        activityRows.Clear();
        lastEventHasRun = false;
        SetItems(activity, Array.Empty<ActivityRow>());
        monActivityCountLabel.Text = "0";
        if (monActivityCountPill is not null)
            Fluent2Controls.ApplyBadgeTone(monActivityCountPill, null, monActivityCountLabel, BadgeTone.Neutral);
        monActivityEmpty.IsVisible = true;
    }

    void ResetMonitoring()
    {
        foreach (var s in sparklines) s.Clear();
        prevCounters = null;
        prevCounterScope = null;
        lastMetrics = null;
        statsTask.Text = "";
        eventsFilter.Text = "";
        statsStateKind = "select";
        statsStateDetail = null;
        eventStateKind = "waiting";
        eventStateDetail = null;
        lastLoadedBudget = null;
        budgetStatusKind = null;
        budgetStatusDetail = null;
        budgetCpu.Text = budgetInsns.Text = budgetMem.Text = budgetDisk.Text = budgetRx.Text = budgetTx.Text = "";
        replayTag.Text = replayTarget.Text = "";
        SetItems(replayList, Array.Empty<RecordingRow>());
        lastReplayCount = 0;
        lastReplayMore = false;
        replayStatusKind = null;
        replayStatusDetail = null;
        engine.ClearRows();
        isolated.ClearRows();
        UpdateKpiTiles(null);
        ResetActivity();
        RenderStatsText();
        RenderEventSummary();
        RenderBudgetState();
        RenderReplayState();
        RenderDockerStatus(engine);
        RenderDockerStatus(isolated);
    }

    void StatisticsFailed(string message)
    {
        eventStateKind = "error";
        eventStateDetail = message;
        ResetActivity();
        RenderEventSummary();
    }

    void DockerFailed(DockerMode mode, string message)
    {
        var ui = mode == DockerMode.Engine ? engine : isolated;
        ui.ClearRows();
        ui.LastCapable = true;
        ui.LastLoaded = true;
        ui.LastError = message;
        RenderDockerStatus(ui);
        UpdateControls();
    }

    void UpdateMonitoringLocale()
    {
        monTitleText.Text = UiStrings.T("mon.title");
        monSubtitleText.Text = UiStrings.T("mon.subtitle");
        statsTask.PlaceholderText = UiStrings.T("mon.task_placeholder");
        monTaskHint.Text = UiStrings.T("mon.task_hint");
        monTabMetricsText.Text = UiStrings.T("mon.tab.metrics");
        monTabBudgetsText.Text = UiStrings.T("mon.tab.budgets");
        monTabReplayText.Text = UiStrings.T("mon.tab.replay");
        monSummaryTitle.Text = L("计数器快照详情", "Counter snapshot");
        monTierNote.Text = UiStrings.T("mon.tier_note");
        monActivityTitle.Text = UiStrings.T("mon.activity_title");
        eventsFilter.PlaceholderText = UiStrings.T("mon.events_filter");

        kpiLabels[0].Text = UiStrings.T("mon.kpi.cpu");
        kpiLabels[1].Text = UiStrings.T("mon.kpi.insns");
        kpiLabels[2].Text = UiStrings.T("mon.kpi.mem");
        kpiLabels[3].Text = UiStrings.T("mon.kpi.disk");
        kpiLabels[4].Text = UiStrings.T("mon.kpi.net");

        budgetTitleText.Text = UiStrings.T("mon.budget.title");
        budgetCpuLbl.Text = UiStrings.T("mon.budget.cpu");
        budgetInsnsLbl.Text = UiStrings.T("mon.budget.insns");
        budgetMemLbl.Text = UiStrings.T("mon.budget.mem");
        budgetDiskLbl.Text = UiStrings.T("mon.budget.disk");
        budgetRxLbl.Text = UiStrings.T("mon.budget.rx");
        budgetTxLbl.Text = UiStrings.T("mon.budget.tx");
        budgetActionLabel.Text = L("超限动作", "Enforcement action");
        budgetPauseItem.Content = L("暂停工作负载 (pause)", "Pause workload");
        budgetTermItem.Content = L("终止工作负载 (terminate)", "Terminate workload");
        if (budgetGetLbl is not null) budgetGetLbl.Text = UiStrings.T("mon.budget.get");
        if (budgetSetLbl is not null) budgetSetLbl.Text = UiStrings.T("mon.budget.set");
        if (budgetResumeLbl is not null) budgetResumeLbl.Text = UiStrings.T("mon.budget.resume");
        if (budgetClearLbl is not null) budgetClearLbl.Text = UiStrings.T("mon.budget.clear");

        replayTitleText.Text = UiStrings.T("mon.replay.title");
        replayHintText.Text = L(
            "录制要求已停止的单核（1 vCPU）amd64 且启用 live 的机器。回放将创建新机器，绝不会覆盖已有机器。",
            "Recording requires a stopped single-vCPU amd64 live machine. Replay creates a new machine and never replaces an existing one.");
        replayTagLbl.Text = UiStrings.T("mon.replay.tag");
        replayTag.PlaceholderText = UiStrings.T("mon.replay.tag");
        replayTargetLbl.Text = UiStrings.T("mon.replay.target");
        replayTarget.PlaceholderText = UiStrings.T("mon.replay.target");
        if (replayRecLbl is not null) replayRecLbl.Text = UiStrings.T("mon.replay.record");
        if (replayStopLbl is not null) replayStopLbl.Text = UiStrings.T("mon.replay.stop");
        if (replayStartLbl is not null) replayStartLbl.Text = UiStrings.T("mon.replay.start");
        if (replayDropLbl is not null) replayDropLbl.Text = UiStrings.T("mon.replay.drop");

        RenderStatsText();
        RenderEventSummary();
        RenderActivity();
        RenderBudgetState();
        if (replayList.ItemsSource is RecordingRow[] recs && recs.Length > 0)
        {
            var prevTag = (replayList.SelectedItem as RecordingRow)?.Tag;
            bool zh = ChrixUiPreferences.IsChinese;
            var updated = recs.Select(r => r with { IsChinese = zh }).ToArray();
            SetItems(replayList, updated);
            if (prevTag is not null)
                replayList.SelectedItem = updated.FirstOrDefault(r => r.Tag == prevTag);
        }
        RenderReplayState();
    }

    void UpdateDockerLocale()
    {
        UpdateDockerLocale(engine);
        UpdateDockerLocale(isolated);
    }

    void UpdateDockerLocale(DockerPage ui)
    {
        if (ui.HeadingText is null) return;
        bool isEngine = ui.Mode == DockerMode.Engine;
        ui.HeadingText.Text = UiStrings.T(isEngine ? "docker.engine.title" : "docker.isolated.title");
        ui.SubtitleText.Text = UiStrings.T(isEngine ? "docker.engine.subtitle" : "docker.isolated.subtitle");
        ui.EndpointTitle.Text = UiStrings.T("docker.endpoint_label");
        ui.All.Content = UiStrings.T("docker.show_stopped");
        ui.NoteText.Text = UiStrings.T("docker.no_mutate_note");
        ui.CopyHostLabel.Text = UiStrings.T("common.copy");
        ui.CopyEnvLabel.Text = UiStrings.T("common.copy");
        if (ui.MarkReadyLabel is not null) ui.MarkReadyLabel.Text = UiStrings.T("docker.mark_ready");
        RenderDockerStatus(ui);
    }

    static bool TryPositiveU64(TextBox field, out string? value)
    {
        value = null;
        var text = field.Text?.Trim();
        if (string.IsNullOrEmpty(text)) return true;
        if (!ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n == 0) return false;
        value = n.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    static ulong ParseU64(string? value) =>
        ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;

    static string FormatDurationNs(ulong ns)
    {
        if (ns >= 1_000_000_000UL) return $"{ns / 1_000_000_000.0:0.##} s";
        if (ns >= 1_000_000UL) return $"{ns / 1_000_000.0:0.##} ms";
        if (ns >= 1_000UL) return $"{ns / 1_000.0:0.#} µs";
        return $"{ns} ns";
    }

    static string FormatCompactCount(ulong value)
    {
        if (value >= 1_000_000_000UL) return $"{value / 1_000_000_000.0:0.##}B";
        if (value >= 1_000_000UL) return $"{value / 1_000_000.0:0.##}M";
        if (value >= 1_000UL) return $"{value / 1_000.0:0.#}K";
        return value.ToString(CultureInfo.InvariantCulture);
    }

    static string FormatBytes(ulong bytes)
    {
        if (bytes >= 1024UL * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):0.##} GiB";
        if (bytes >= 1024UL * 1024) return $"{bytes / (1024.0 * 1024):0.##} MiB";
        if (bytes >= 1024UL) return $"{bytes / 1024.0:0.#} KiB";
        return $"{bytes} B";
    }

    static string? GetString(JsonElement value, string key) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var item) && item.ValueKind == JsonValueKind.String
            ? item.GetString() : null;

    static string Counter(string? value) => ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
        ? n.ToString(CultureInfo.InvariantCulture) : L("未报告", "not reported");
}
