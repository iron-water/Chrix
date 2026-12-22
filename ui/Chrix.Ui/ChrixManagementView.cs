// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

/// <summary>Management pages shared by Desktop and a trusted IWorkspacePage adapter.</summary>
public sealed partial class ChrixManagementView : UserControl, IDisposable
{
    static readonly JsonSerializerOptions WireJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    sealed class ConnectionScope
    {
        internal readonly CancellationTokenSource Stop = new();
        internal readonly Channel<byte> Dirty = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.DropWrite
        });
        internal MachineClient? Client;
        internal bool LiveEvents;
    }

    sealed record MachineRow(ChrixMachineIdentity Key, Architecture Arch, MachineState State, int Cpus, int RamMiB, string Image, bool Live, string? Revision = null)
    {
        public override string ToString() => $"{Key.Name}  •  {State}";
    }

    enum Page
    {
        Machines = 0,
        Images = 1,
        Terminal = 2,
        Snapshots = 3,
        Statistics = 4,
        Engine = 5,
        Isolated = 6,
        Settings = 7,
        Linux = 8,
        Files = 9,
        Grants = 10
    }

    enum ConnectionKind { Disconnected, Connecting, ConnectedEvents, ConnectedPolling, DisplayDelayed, Unavailable }

    sealed class NavItem(Page page, string labelKey, string iconPath, Button button, Border surface, Border indicator, PathIcon icon, TextBlock label)
    {
        internal readonly Page Page = page;
        internal readonly string LabelKey = labelKey;
        internal readonly string IconPath = iconPath;
        internal readonly Button Button = button;
        internal readonly Border Surface = surface;
        internal readonly Border Indicator = indicator;
        internal readonly PathIcon Icon = icon;
        internal readonly TextBlock Label = label;
        internal bool Hovered;
        internal bool? BoundActive;
        internal bool? BoundHovered;
        internal IDisposable? SurfaceBgBinding;
        internal IDisposable? IconFgBinding;
        internal IDisposable? LabelFgBinding;
    }

    readonly ChrixUiHostOptions host;
    readonly TextBlock connectionLabel = Text("", "ConnectionState");
    readonly TextBlock feedback = Text("", "OperationState");
    readonly TextBlock selectedLabel = Text("", "SelectedMachine");
    readonly TextBlock machineMessage = Text();
    readonly ListBox machineList = new() { Name = "MachineList", MinWidth = 175, MinHeight = 56, MaxHeight = 360, Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
    readonly CheckBox showAll = new() { Name = "ShowAll", VerticalAlignment = VerticalAlignment.Center };
    readonly TabControl tabs = new() { Name = "ManagementPages", Padding = new Thickness(0), Margin = new Thickness(0), Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
    readonly List<(Button Button, Func<bool> Enabled)> actions = [];
    readonly List<NavItem> navItems = [];
    readonly List<(TextBlock Header, string Key)> navGroupHeaders = [];

    readonly TextBlock brandSubtitle = new() { FontSize = 11.5 };
    readonly TextBlock headerTitle = new() { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
    readonly TextBlock headerSubtitle = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
    readonly Button refreshButton = new() { Name = "Refresh" };
    readonly Button reconnectButton = new() { Name = "Reconnect" };
    readonly Button themeToggleButton = new() { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Center };
    readonly Button langToggleButton = new() { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Center };
    readonly Button feedbackDismiss = new() { Content = "×", Padding = new Thickness(8, 2), FontSize = 14, Background = Brushes.Transparent, BorderThickness = new Thickness(0), VerticalAlignment = VerticalAlignment.Center };
    readonly Border connectionPill;
    readonly Ellipse connectionDot;
    readonly Border selectedPill;
    readonly Ellipse selectedDot;
    readonly Border feedbackBar;

    IReadOnlySet<ChrixMachineIdentity> workspace = FrozenSet<ChrixMachineIdentity>.Empty;
    MachineRow[] catalog = [];
    ChrixMachineIdentity? selection, focusAfterRefresh;
    ConnectionScope? connection;
    ConnectionKind connectionKind = ConnectionKind.Disconnected;
    string? connectionErrorDetail;
    CancellationTokenSource context = new();
    int revision;
    bool active, attached, disposed, bindingList, busy;

    /// <summary>Construct on the Avalonia UI thread. Call SetActive(true) when the host shows the page.</summary>
    public ChrixManagementView(ChrixUiHostOptions options)
    {
        host = options ?? throw new ArgumentNullException(nameof(options));
        Fluent2Tokens.Install(Resources);
        FontFamily = new FontFamily(Fluent2Tokens.FontUi);
        BindBrush(BackgroundProperty, "F2CanvasBrush");

        // Visually collapse only the outer ManagementPages tab headers while preserving all 11 TabItems.
        tabs.Styles.Add(new Style(x => x.OfType<TabItem>().Class("chrix-hidden-tab"))
        {
            Setters =
            {
                new Setter(HeightProperty, 0.0),
                new Setter(MinHeightProperty, 0.0),
                new Setter(MaxHeightProperty, 0.0),
                new Setter(PaddingProperty, new Thickness(0)),
                new Setter(MarginProperty, new Thickness(0)),
                new Setter(OpacityProperty, 0.0),
                new Setter(IsHitTestVisibleProperty, false),
                new Setter(IsTabStopProperty, false),
                new Setter(BorderThicknessProperty, new Thickness(0))
            }
        });

        // Build connection status pill (supports clean wrapping inside the sidebar).
        connectionDot = new Ellipse { Width = 7, Height = 7, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 5, 0, 0) };
        connectionLabel.FontSize = 11.5;
        connectionLabel.FontWeight = FontWeight.Medium;
        var connGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 8 };
        connGrid.Children.Add(connectionDot);
        Grid.SetColumn(connectionLabel, 1);
        connGrid.Children.Add(connectionLabel);
        connectionPill = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            Padding = new Thickness(10, 8),
            BorderThickness = new Thickness(1),
            Child = connGrid
        };
        BindBrush(connectionPill, Border.BorderBrushProperty, "F2BorderBrush");

        // Build active machine pill shown in the content header across every page.
        selectedDot = new Ellipse { Width = 7, Height = 7, VerticalAlignment = VerticalAlignment.Center };
        selectedLabel.FontSize = 12;
        selectedLabel.FontWeight = FontWeight.Medium;
        selectedLabel.TextWrapping = TextWrapping.Wrap;
        var selRow = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 8 };
        selRow.Children.Add(selectedDot);
        Grid.SetColumn(selectedLabel, 1);
        selRow.Children.Add(selectedLabel);
        selectedPill = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusPill,
            Padding = new Thickness(11, 5),
            BorderThickness = new Thickness(1),
            HorizontalAlignment = HorizontalAlignment.Left,
            Child = selRow
        };
        BindBrush(selectedPill, Border.BorderBrushProperty, "F2BorderBrush");

        // Build dismissible operation feedback InfoBar (feedback TextBlock always stays in the visual tree).
        feedbackDismiss.Click += (_, _) => feedback.Text = "";
        BindBrush(feedbackDismiss, TemplatedControl.ForegroundProperty, "F2TextSecondaryBrush");
        feedbackBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, feedback, BadgeTone.Info, feedbackDismiss);
        feedbackBar.IsVisible = false;
        feedback.PropertyChanged += (_, e) =>
        {
            if (e.Property == TextBlock.TextProperty) UpdateFeedbackBar();
        };

        // Toolbar commands
        refreshButton.Click += (_, _) => Wake();
        Fluent2Controls.StyleSubtleButton(refreshButton);
        reconnectButton.Click += (_, _) => { StopConnection(); EnsureConnection(); };
        Fluent2Controls.StyleSubtleButton(reconnectButton);
        showAll.IsVisible = host.IsWorkspace;
        showAll.IsCheckedChanged += (_, _) => ChangeScope();

        machineList.SelectionChanged += (_, _) =>
        {
            if (!bindingList) SelectMachine((machineList.SelectedItem as MachineRow)?.Key);
        };

        // Sidebar footer theme/language toggles
        Fluent2Controls.StyleSubtleButton(themeToggleButton);
        themeToggleButton.Padding = new Thickness(8, 6);
        themeToggleButton.FontSize = 12;
        themeToggleButton.Click += (_, _) => CycleTheme();

        Fluent2Controls.StyleSubtleButton(langToggleButton);
        langToggleButton.Padding = new Thickness(8, 6);
        langToggleButton.FontSize = 12;
        langToggleButton.Click += (_, _) => CycleLanguage();

        // Build all 11 tabs in exact contract order 0..10.
        tabs.ItemsSource = new[]
        {
            Tab("Machines", BuildMachines()),
            Tab("Images", BuildImages()),
            Tab("Terminal", BuildTerminal()),
            Tab("Snapshots", BuildSnapshots()),
            Tab("Statistics", BuildStatistics()),
            Tab("Engine", BuildDocker(DockerMode.Engine)),
            Tab("Isolated", BuildDocker(DockerMode.Isolated)),
            Tab("Settings", BuildSettings()),
            Tab("Linux", BuildLinux()),
            Tab("Files", BuildFiles()),
            Tab("Grants", BuildGrants())
        };
        tabs.SelectedIndex = 0;
        tabs.SelectionChanged += (_, e) =>
        {
            if (!ReferenceEquals(e.Source, tabs)) return;
            if (CurrentPage != Page.Terminal) StopTerminal();
            if (CurrentPage != Page.Linux) { DetachLinux(); StopAudio(); }
            UpdateNavSelection();
            Wake();
        };

        // Assemble left Fluent 2 NavigationView sidebar (244px).
        var sidebar = BuildSidebar();

        // Assemble right content column.
        var toolbar = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 8, LineSpacing = 6, VerticalAlignment = VerticalAlignment.Center };
        toolbar.Children.AddRange([showAll, refreshButton, reconnectButton]);

        var titleStack = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        BindBrush(headerTitle, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        BindBrush(headerSubtitle, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");
        titleStack.Children.AddRange([headerTitle, headerSubtitle]);

        var headerTop = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 16 };
        headerTop.Children.Add(titleStack);
        Grid.SetColumn(toolbar, 1);
        headerTop.Children.Add(toolbar);

        var headerStack = new StackPanel { Spacing = 10, Children = { headerTop, selectedPill, feedbackBar } };
        var headerFrame = new Border
        {
            Padding = new Thickness(24, 18, 24, 14),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = headerStack
        };
        BindBrush(headerFrame, Border.BorderBrushProperty, "F2DividerBrush");

        var contentDock = new DockPanel { LastChildFill = true };
        DockPanel.SetDock(headerFrame, Dock.Top);
        contentDock.Children.AddRange([headerFrame, tabs]);

        var root = new Grid { ColumnDefinitions = new ColumnDefinitions("244,*") };
        root.Children.Add(sidebar);
        Grid.SetColumn(contentDock, 1);
        root.Children.Add(contentDock);
        Content = root;

        ChrixUiPreferences.LanguageChanged += OnLanguageChanged;
        ChrixUiPreferences.ThemeChanged += OnThemeChanged;

        SetConnectionStatus(ConnectionKind.Disconnected);
        UpdateChromeLocale();
        UpdateNavSelection();
        UpdateFeedbackBar();
        UpdateControls();
    }

    Border BuildSidebar()
    {
        var brandTitle = new TextBlock
        {
            Text = UiStrings.T("app.title"),
            FontSize = 16,
            FontWeight = FontWeight.SemiBold,
            FontFamily = new FontFamily(Fluent2Tokens.FontDisplay)
        };
        BindBrush(brandTitle, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        BindBrush(brandSubtitle, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");

        var brandText = new StackPanel { Spacing = 1, VerticalAlignment = VerticalAlignment.Center, Children = { brandTitle, brandSubtitle } };
        var brandRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 10,
            Margin = new Thickness(8, 4, 8, 14),
            Children = { Fluent2Controls.CreateLogoBadge(30), brandText }
        };

        var navStack = new StackPanel { Spacing = 2 };
        navStack.Children.Add(CreateNavGroupHeader("nav.group.workspace", first: true));
        navStack.Children.Add(CreateNavItem(Page.Machines, "nav.machines", Fluent2Icons.Machines));
        navStack.Children.Add(CreateNavItem(Page.Images, "nav.images", Fluent2Icons.Images));
        navStack.Children.Add(CreateNavItem(Page.Terminal, "nav.terminal", Fluent2Icons.Terminal));
        navStack.Children.Add(CreateNavItem(Page.Snapshots, "nav.snapshots", Fluent2Icons.Branch));
        navStack.Children.Add(CreateNavItem(Page.Files, "nav.files", Fluent2Icons.Folder));
        navStack.Children.Add(CreateNavItem(Page.Grants, "nav.grants", Fluent2Icons.Share));

        navStack.Children.Add(CreateNavGroupHeader("nav.group.containers", first: false));
        navStack.Children.Add(CreateNavItem(Page.Engine, "nav.engine", Fluent2Icons.Docker));
        navStack.Children.Add(CreateNavItem(Page.Isolated, "nav.isolated", Fluent2Icons.Shield));
        navStack.Children.Add(CreateNavItem(Page.Linux, "nav.linux", Fluent2Icons.Window));

        navStack.Children.Add(CreateNavGroupHeader("nav.group.observe", first: false));
        navStack.Children.Add(CreateNavItem(Page.Statistics, "nav.statistics", Fluent2Icons.Chart));

        var navScroll = new ScrollViewer
        {
            Content = navStack,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };

        var toggles = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 6 };
        toggles.Children.Add(themeToggleButton);
        Grid.SetColumn(langToggleButton, 1);
        toggles.Children.Add(langToggleButton);

        var footer = new StackPanel
        {
            Spacing = 8,
            Margin = new Thickness(0, 8, 0, 0),
            Children =
            {
                Fluent2Controls.Separator(),
                CreateNavItem(Page.Settings, "nav.settings", Fluent2Icons.Settings),
                toggles,
                connectionPill
            }
        };

        var dock = new DockPanel { LastChildFill = true, Margin = new Thickness(10, 14, 10, 12) };
        DockPanel.SetDock(brandRow, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        dock.Children.AddRange([brandRow, footer, navScroll]);

        var sidebar = new Border
        {
            BorderThickness = new Thickness(0, 0, 1, 0),
            Child = dock
        };
        BindBrush(sidebar, Border.BackgroundProperty, "F2SidebarBrush");
        BindBrush(sidebar, Border.BorderBrushProperty, "F2DividerBrush");
        return sidebar;
    }

    TextBlock CreateNavGroupHeader(string key, bool first)
    {
        var label = new TextBlock
        {
            Text = UiStrings.T(key),
            FontSize = 11,
            FontWeight = FontWeight.SemiBold,
            Margin = new Thickness(12, first ? 2 : 12, 10, 4)
        };
        BindBrush(label, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");
        navGroupHeaders.Add((label, key));
        return label;
    }

    Button CreateNavItem(Page page, string labelKey, string iconPath)
    {
        var indicator = new Border
        {
            Width = 3,
            Height = 16,
            CornerRadius = Fluent2Tokens.RadiusPill,
            VerticalAlignment = VerticalAlignment.Center,
            Opacity = 0
        };
        BindBrush(indicator, Border.BackgroundProperty, "F2AccentBrush");

        var icon = Fluent2Icons.Icon(iconPath, 16, "F2TextSecondaryBrush");
        var label = new TextBlock
        {
            Text = UiStrings.T(labelKey),
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };

        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*"), ColumnSpacing = 9 };
        row.Children.Add(indicator);
        Grid.SetColumn(icon, 1);
        row.Children.Add(icon);
        Grid.SetColumn(label, 2);
        row.Children.Add(label);

        var surface = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusButton,
            Padding = new Thickness(6, 7, 10, 7),
            Background = Brushes.Transparent,
            Child = row
        };

        var button = new Button
        {
            Content = surface,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            Margin = new Thickness(0),
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Template = new FuncControlTemplate<Button>((btn, _) =>
            {
                var presenter = new ContentPresenter
                {
                    Background = Brushes.Transparent,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    VerticalAlignment = VerticalAlignment.Stretch
                };
                presenter.Bind(ContentPresenter.ContentProperty, btn.GetObservable(ContentControl.ContentProperty));
                return presenter;
            })
        };

        var item = new NavItem(page, labelKey, iconPath, button, surface, indicator, icon, label);
        navItems.Add(item);
        button.PointerEntered += (_, _) => { item.Hovered = true; ApplyNavItemVisual(item); };
        button.PointerExited += (_, _) => { item.Hovered = false; ApplyNavItemVisual(item); };
        button.Click += (_, _) => { tabs.SelectedIndex = (int)page; };
        return button;
    }

    void ApplyNavItemVisual(NavItem item)
    {
        bool isActive = CurrentPage == item.Page;
        if (item.BoundActive == isActive && item.BoundHovered == item.Hovered) return;
        item.BoundActive = isActive;
        item.BoundHovered = item.Hovered;

        item.Indicator.Opacity = isActive ? 1 : 0;
        item.Label.FontWeight = isActive ? FontWeight.SemiBold : FontWeight.Normal;

        item.IconFgBinding?.Dispose();
        item.IconFgBinding = item.Icon.Bind(TemplatedControl.ForegroundProperty, item.Icon.GetResourceObservable(isActive ? "F2AccentBrush" : "F2TextSecondaryBrush"));
        item.LabelFgBinding?.Dispose();
        item.LabelFgBinding = item.Label.Bind(TextBlock.ForegroundProperty, item.Label.GetResourceObservable(isActive ? "F2TextPrimaryBrush" : "F2TextSecondaryBrush"));

        item.SurfaceBgBinding?.Dispose();
        item.SurfaceBgBinding = null;
        if (isActive) item.SurfaceBgBinding = item.Surface.Bind(Border.BackgroundProperty, item.Surface.GetResourceObservable("F2SelectedNavBrush"));
        else if (item.Hovered) item.SurfaceBgBinding = item.Surface.Bind(Border.BackgroundProperty, item.Surface.GetResourceObservable("F2HoverBrush"));
        else item.Surface.Background = Brushes.Transparent;
    }

    void UpdateNavSelection()
    {
        foreach (var item in navItems) ApplyNavItemVisual(item);
        var (titleKey, subtitleKey) = PageHeaderKeys(CurrentPage);
        headerTitle.Text = UiStrings.T(titleKey);
        headerSubtitle.Text = UiStrings.T(subtitleKey);
    }

    static (string TitleKey, string SubtitleKey) PageHeaderKeys(Page page) => page switch
    {
        Page.Machines => ("machines.title", "machines.subtitle"),
        Page.Images => ("images.title", "images.subtitle"),
        Page.Terminal => ("term.title", "term.subtitle"),
        Page.Snapshots => ("snap.title", "snap.subtitle"),
        Page.Statistics => ("mon.title", "mon.subtitle"),
        Page.Engine => ("docker.engine.title", "docker.engine.subtitle"),
        Page.Isolated => ("docker.isolated.title", "docker.isolated.subtitle"),
        Page.Settings => ("settings.title", "settings.subtitle"),
        Page.Linux => ("linux.title", "linux.subtitle"),
        Page.Files => ("files.title", "files.subtitle"),
        Page.Grants => ("grants.title", "grants.subtitle"),
        _ => ("machines.title", "machines.subtitle")
    };

    void UpdateFeedbackBar()
    {
        var text = feedback.Text ?? "";
        bool hasText = text.Length > 0;
        feedbackBar.IsVisible = hasText;
        if (!hasText) return;
        var tone = ClassifyFeedbackTone(text);
        Fluent2Controls.SetInfoBarTone(feedbackBar, tone);
    }

    static BadgeTone ClassifyFeedbackTone(string text)
    {
        if (text.Contains("did not authorize", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("conflict", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("rejected", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("invalid", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("unavailable", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("unsupported", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("did not complete", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("未授权", StringComparison.Ordinal) ||
            text.Contains("冲突", StringComparison.Ordinal) ||
            text.Contains("拒绝", StringComparison.Ordinal) ||
            text.Contains("无效", StringComparison.Ordinal) ||
            text.Contains("不可用", StringComparison.Ordinal) ||
            text.Contains("不支持", StringComparison.Ordinal) ||
            text.Contains("超时", StringComparison.Ordinal))
            return BadgeTone.Danger;

        if (text.Contains("unknown", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("again", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("未知", StringComparison.Ordinal) ||
            text.Contains("重新选择", StringComparison.Ordinal))
            return BadgeTone.Warning;

        if (text.Contains("started", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("stopped", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("created", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("deleted", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("applied", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("saved", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("removed", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("已启动", StringComparison.Ordinal) ||
            text.Contains("已停止", StringComparison.Ordinal) ||
            text.Contains("已创建", StringComparison.Ordinal) ||
            text.Contains("已删除", StringComparison.Ordinal) ||
            text.Contains("已应用", StringComparison.Ordinal) ||
            text.Contains("已保存", StringComparison.Ordinal) ||
            text.Contains("已移除", StringComparison.Ordinal) ||
            text.Contains("已挂载", StringComparison.Ordinal) ||
            text.Contains("已上传", StringComparison.Ordinal) ||
            text.Contains("已下载", StringComparison.Ordinal) ||
            text.Contains("已发布", StringComparison.Ordinal))
            return BadgeTone.Success;

        return BadgeTone.Info;
    }

    void SetConnectionStatus(ConnectionKind kind, string? detail = null)
    {
        connectionKind = kind;
        connectionErrorDetail = detail;
        RenderConnectionStatus();
    }

    void RenderConnectionStatus()
    {
        var (text, tone) = connectionKind switch
        {
            ConnectionKind.Connecting => (UiStrings.T("common.connecting"), BadgeTone.Warning),
            ConnectionKind.ConnectedEvents => (UiStrings.T("common.connected_events"), BadgeTone.Success),
            ConnectionKind.ConnectedPolling => (UiStrings.T("common.connected_polling"), BadgeTone.Info),
            ConnectionKind.DisplayDelayed => (UiStrings.T("common.display_delayed"), BadgeTone.Warning),
            ConnectionKind.Unavailable => (UiStrings.F("common.unavailable", connectionErrorDetail ?? ""), BadgeTone.Danger),
            _ => (UiStrings.T("common.disconnected"), BadgeTone.Neutral)
        };
        connectionLabel.Text = text;
        Fluent2Controls.ApplyBadgeTone(connectionPill, connectionDot, connectionLabel, tone);
    }

    static void CycleTheme() => ChrixUiPreferences.Theme = ChrixUiPreferences.Theme switch
    {
        ChrixThemeMode.System => ChrixThemeMode.Light,
        ChrixThemeMode.Light => ChrixThemeMode.Dark,
        _ => ChrixThemeMode.System
    };

    static void CycleLanguage() => ChrixUiPreferences.Language = ChrixUiPreferences.Language switch
    {
        ChrixUiLanguage.Auto => ChrixUiLanguage.Chinese,
        ChrixUiLanguage.Chinese => ChrixUiLanguage.English,
        _ => ChrixUiLanguage.Auto
    };

    void UpdateToggleButtons()
    {
        bool isDark = Fluent2Tokens.ResolveVariant(ChrixUiPreferences.Theme) == ThemeVariant.Dark;
        string themeLabel = ChrixUiPreferences.Theme switch
        {
            ChrixThemeMode.Light => UiStrings.T("common.theme.light"),
            ChrixThemeMode.Dark => UiStrings.T("common.theme.dark"),
            _ => UiStrings.T("common.theme.system")
        };
        Fluent2Controls.ButtonWithIcon(themeToggleButton, isDark ? Fluent2Icons.Moon : Fluent2Icons.Sun, themeLabel);

        string langLabel = ChrixUiPreferences.Language switch
        {
            ChrixUiLanguage.Chinese => "中文",
            ChrixUiLanguage.English => "EN",
            _ => UiStrings.T("common.lang.auto")
        };
        Fluent2Controls.ButtonWithIcon(langToggleButton, Fluent2Icons.Globe, langLabel);
    }

    void UpdateChromeLocale()
    {
        brandSubtitle.Text = UiStrings.T(host.IsWorkspace ? "app.workspace_subtitle" : "app.subtitle");
        showAll.Content = UiStrings.T("common.show_all");
        Fluent2Controls.ButtonWithIcon(refreshButton, Fluent2Icons.Refresh, UiStrings.T("common.refresh"));
        Fluent2Controls.ButtonWithIcon(reconnectButton, Fluent2Icons.Plug, UiStrings.T("common.reconnect"));
        foreach (var (header, key) in navGroupHeaders) header.Text = UiStrings.T(key);
        foreach (var item in navItems) item.Label.Text = UiStrings.T(item.LabelKey);
        UpdateToggleButtons();
        RenderConnectionStatus();
        UpdateNavSelection();
    }

    void OnLanguageChanged()
    {
        if (disposed) return;
        if (!Dispatcher.UIThread.CheckAccess()) { Dispatcher.UIThread.Post(OnLanguageChanged); return; }
        if (disposed) return;
        RefreshLocalization();
    }

    void OnThemeChanged()
    {
        if (disposed) return;
        if (!Dispatcher.UIThread.CheckAccess()) { Dispatcher.UIThread.Post(OnThemeChanged); return; }
        if (disposed) return;
        UpdateToggleButtons();
        SyncPreferencePickers();
        machineList.Resources["ListBoxItemBackgroundSelected"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundSelectedUnfocused"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundSelectedPointerOver"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundPointerOver"] = Fluent2Tokens.Fallback("F2HoverBrush");
        imageList.Resources["ListBoxItemBackgroundSelected"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundSelectedUnfocused"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundSelectedPointerOver"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundPointerOver"] = Fluent2Tokens.Fallback("F2HoverBrush");
        foreach (var item in navItems) ApplyNavItemVisual(item);
        UpdateFeedbackBar();
        RenderConnectionStatus();
        RenderCatalog();
    }

    void RefreshLocalization()
    {
        UpdateChromeLocale();
        RefreshMachineTemplates();
        RenderCatalog();
        UpdateMachinesLocale();
        UpdateImagesLocale();
        UpdateTerminalLocale();
        UpdateSnapshotsLocale();
        UpdateMonitoringLocale();
        UpdateDockerLocale();
        UpdateSettingsLocale();
        UpdateLinuxLocale();
        UpdateFilesLocale();
        UpdateGrantsLocale();
        UpdateControls();
    }

    void BindBrush(AvaloniaProperty property, string resourceKey) => BindBrush(this, property, resourceKey);
    static void BindBrush(Control target, AvaloniaProperty property, string resourceKey) =>
        target.Bind(property, target.GetResourceObservable(resourceKey));

    /// <summary>Use host-issued workspace bindings, not a name, path or event. Clears the old workspace context.</summary>
    public void SetWorkspaceMachines(IEnumerable<ChrixMachineIdentity> machines)
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed) return;
        if (!host.IsWorkspace) throw new InvalidOperationException("Only a workspace view accepts workspace bindings.");
        ArgumentNullException.ThrowIfNull(machines);
        var keys = machines.ToFrozenSet();
        if (keys.Any(k => k is null || !ValidName(k.Name) || !ValidId(k.InstanceId)) ||
            keys.GroupBy(k => k.Name, StringComparer.Ordinal).Any(g => g.Count() != 1))
            throw new ArgumentException("Workspace binding requires exact machine identities.", nameof(machines));
        workspace = keys;
        if (showAll.IsChecked == true) showAll.SetCurrentValue(ToggleButton.IsCheckedProperty, false);
        else ChangeScope();
    }

    /// <summary>Map to Show/Hide; hide releases control/data connections, terminals and P6 attachments.</summary>
    public void SetActive(bool value)
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed || active == value) return;
        active = value;
        if (active) EnsureConnection(); else StopConnection();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        attached = true;
        TrackPresentationWindow();
        EnsureConnection();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        attached = false;
        UntrackPresentationWindow();
        if (!disposed) StopConnection();
        base.OnDetachedFromVisualTree(e);
    }

    public void Dispose()
    {
        Dispatcher.UIThread.VerifyAccess();
        if (disposed) return;
        disposed = true;
        ChrixUiPreferences.LanguageChanged -= OnLanguageChanged;
        ChrixUiPreferences.ThemeChanged -= OnThemeChanged;
        foreach (var item in navItems)
        {
            item.SurfaceBgBinding?.Dispose();
            item.IconFgBinding?.Dispose();
            item.LabelFgBinding?.Dispose();
        }
        UntrackPresentationWindow();
        StopConnection();
        context.Cancel();
        context.Dispose();
    }

    Page CurrentPage => tabs.SelectedIndex >= 0 ? (Page)tabs.SelectedIndex : Page.Machines;
    bool IsFullView => !host.IsWorkspace || showAll.IsChecked == true;
    bool CanMutate => !host.IsWorkspace || host.Policy is not null;
    bool Has(string capability) => connection?.Client?.Supports(capability) == true;
    MachineRow? Selected => catalog.FirstOrDefault(x => x.Key == selection && Visible(x.Key));
    bool Visible(ChrixMachineIdentity key) => IsFullView || workspace.Contains(key);
    bool Ready => connection?.Client is not null && !busy;
    bool Editing => Ready && CanMutate;

    void EnsureConnection()
    {
        if (disposed || !active || !attached || connection != null) return;
        var next = new ConnectionScope();
        connection = next;
        _ = MaintainConnectionAsync(next);
    }

    void StopConnection()
    {
        var old = connection;
        connection = null;
        old?.Stop.Cancel();
        catalog = [];
        focusAfterRefresh = null;
        SelectMachine(null, force: true);
        RenderCatalog();
        SetConnectionStatus(ConnectionKind.Disconnected);
    }

    void ChangeScope()
    {
        if (disposed) return;
        focusAfterRefresh = null;
        SelectMachine(null, force: true);
        RenderCatalog();
        Wake();
    }

    void SelectMachine(ChrixMachineIdentity? key, bool force = false)
    {
        if (!force && selection == key) return;
        selection = key;
        ++revision;
        context.Cancel();
        context.Dispose();
        context = new();
        StopTerminal(clearScreen: true);
        DetachLinux();
        StopAudio();
        ResetDetails();
        SyncSettingsDraft(Selected, reset: true);
        feedback.Text = "";
        Wake();
    }

    void RenderCatalog()
    {
        var visibleRows = catalog.Where(x => Visible(x.Key)).OrderBy(x => x.Key.Name, StringComparer.Ordinal).ToArray();
        if (focusAfterRefresh is { } target && visibleRows.Any(x => x.Key == target))
        {
            focusAfterRefresh = null;
            SelectMachine(target);
        }
        else if (selection is { } old && !visibleRows.Any(x => x.Key == old)) SelectMachine(null);

        var filteredRows = FilterMachines(visibleRows);
        bindingList = true;
        try
        {
            SetItems(machineList, filteredRows);
            machineList.SelectedItem = ((IEnumerable<MachineRow>)machineList.ItemsSource!).FirstOrDefault(x => x.Key == selection);
        }
        finally { bindingList = false; }

        machineMessage.Text = visibleRows.Length != 0
            ? UiStrings.F("common.count.machines", visibleRows.Length)
            : UiStrings.T(IsFullView ? "common.no_machines" : "common.no_workspace_machines");

        var selected = Selected;
        SyncSettingsDraft(selected);
        selectedLabel.Text = selected is null
            ? UiStrings.T("common.no_selection")
            : $"{selected.Key.Name}  ·  {StateText(selected.State)}  ·  {ArchitectureName(selected.Arch)}  ·  {selected.Cpus} vCPU  ·  {selected.RamMiB} MiB  ·  {(selected.Live ? UiStrings.T("common.live") : UiStrings.T("common.cold"))}";
        Fluent2Controls.ApplyBadgeTone(selectedPill, selectedDot, selectedLabel, selected is null ? BadgeTone.Neutral : StateTone(selected.State));

        UpdateMachinesSummary(visibleRows, filteredRows);

        if (selected?.State != MachineState.Running) StopTerminal();
        if (selected?.State is not (MachineState.Running or MachineState.Paused)) DetachLinux();
        else UpdatePresentationActivity();
        if (selected?.State != MachineState.Running) StopAudio();
        UpdateControls();
    }

    void Wake() => connection?.Dirty.Writer.TryWrite(0);

    async Task MaintainConnectionAsync(ConnectionScope scope)
    {
        var stop = scope.Stop.Token;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    SetConnectionStatus(ConnectionKind.Connecting);
                    using var handshake = Deadline(stop, 14);
                    await using var client = await host.Connect(handshake.Token);
                    stop.ThrowIfCancellationRequested();
                    scope.Client = client;
                    scope.LiveEvents = false;
                    string? subscription = null;
                    void Notify(string method, JsonElement data)
                    {
                        if (method == MachineNotifications.EventsItem &&
                            data.TryGetProperty("subscriptionId", out var id) && id.ValueKind == JsonValueKind.String &&
                            id.GetString() == Volatile.Read(ref subscription)) scope.Dirty.Writer.TryWrite(0);
                    }
                    client.Notification += Notify;
                    try
                    {
                        if (client.Supports(MachineCapabilities.Events))
                        {
                            try
                            {
                                var sub = await Read<EventSubscribeResult>(client, EventsSubscribe,
                                    new EventSubscribeParams { Kinds = RefreshKinds(client) }, stop);
                                Volatile.Write(ref subscription, sub.SubscriptionId);
                                scope.LiveEvents = true;
                            }
                            catch (ChrixRpcException) { /* Polling is only a read fallback. */ }
                        }
                        while (true)
                        {
                            stop.ThrowIfCancellationRequested();
                            SetConnectionStatus(scope.LiveEvents ? ConnectionKind.ConnectedEvents : ConnectionKind.ConnectedPolling);
                            try
                            {
                                var machines = await Read<Chrix.Sdk.Generated.MachineList>(client, MachineMethods.MachineList, null, stop);
                                stop.ThrowIfCancellationRequested();
                                catalog = machines.Machines.Select(m => new MachineRow(Identity(m), m.Arch, m.State, m.Cpus, m.RamMiB, m.Image, m.Live, m.Revision)).ToArray();
                                RenderCatalog();
                                using var detail = CancellationTokenSource.CreateLinkedTokenSource(stop, context.Token);
                                var page = CurrentPage;
                                try { await LoadPage(client, page, Selected, revision, detail.Token); }
                                catch (OperationCanceledException) when (detail.IsCancellationRequested) { }
                                catch (ChrixRpcException e) when (!detail.IsCancellationRequested) { PageFailed(e, page); }
                                catch (ChrixRpcException) { /* Reply belongs to a retired selection. */ }
                            }
                            catch (TimeoutException) when (CurrentPage == Page.Linux && linuxAttachment?.IsValid == true)
                            {
                                // A snapshot can hold the daemon's registry across a read deadline.
                                // Keep the broker-owned lease and let the next refresh reconcile it.
                                SetConnectionStatus(ConnectionKind.DisplayDelayed);
                            }
                            await WaitDirty(scope, stop);
                        }
                    }
                    finally { client.Notification -= Notify; }
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception e) when (Recoverable(e))
                {
                    if (!stop.IsCancellationRequested)
                    {
                        scope.Client = null;
                        catalog = [];
                        SelectMachine(null, force: true);
                        RenderCatalog();
                        SetConnectionStatus(ConnectionKind.Unavailable, Explain(e));
                        await Task.Delay(TimeSpan.FromSeconds(2), stop);
                    }
                }
                finally { scope.Client = null; }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            if (ReferenceEquals(connection, scope)) connection = null;
            scope.Stop.Dispose();
        }
    }

    // A single bounded invalidation wakes a read, not an action. Initial read after subscribe
    // covers the reply/first notification race; periodic reconciliation covers absent/lost events.
    static async Task WaitDirty(ConnectionScope scope, CancellationToken stop)
    {
        using var timeout = Deadline(stop, 2);
        try { await scope.Dirty.Reader.WaitToReadAsync(timeout.Token); }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { return; }
        await Task.Delay(140, stop);
        while (scope.Dirty.Reader.TryRead(out _)) { }
    }

    static EventKind[] RefreshKinds(MachineClient client)
    {
        EventKind[] kinds = [EventKind.MachineCreated, EventKind.MachineConfigured, EventKind.MachineStarted,
            EventKind.MachineStopped, EventKind.MachinePaused, EventKind.MachineResumed, EventKind.MachineFailed,
            EventKind.MachineDeleted, EventKind.SnapshotCreated, EventKind.SnapshotDropped, EventKind.SnapshotForked,
            EventKind.SnapshotRestored, EventKind.ExecStarted, EventKind.ExecExited, EventKind.ExecLost];
        return client.Supports(MachineCapabilities.ResourceBudgets) ? [.. kinds, EventKind.MeterSample,
            EventKind.BudgetExceeded, EventKind.BudgetUnavailable] : kinds;
    }

    static async Task<T> Read<T>(MachineClient client, string method, object? parameters, CancellationToken cancellation)
    {
        using var deadline = Deadline(cancellation, 6);
        try { return Decode<T>(await client.CallAsync(method, parameters, deadline.Token)); }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { throw new TimeoutException(); }
    }

    static T Decode<T>(JsonElement json) => json.Deserialize<T>(WireJson) ?? throw new JsonException("Missing Machine API result.");

    static ChrixMachineIdentity Identity(Machine value) => ValidName(value.Name) && ValidId(value.InstanceId)
        ? new(value.Name, value.InstanceId) : throw new JsonException("Invalid machine identity.");

    static bool ValidId(string? value) => value is { Length: 32 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') && value.Any(c => c != '0');

    static bool ValidName(string? value) => value is { Length: >= 1 and <= 40 } && value[0] is >= 'a' and <= 'z' &&
        value.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-') &&
        value is not ("con" or "prn" or "aux" or "nul") &&
        !(value.Length == 4 && value[3] is >= '1' and <= '9' && value[..3] is "com" or "lpt");

    static string ArchitectureName(Architecture arch) => arch == Architecture.Arm64 ? "arm64" : "amd64";

    static string StateText(MachineState state) => state switch
    {
        MachineState.Running => UiStrings.T("state.running"),
        MachineState.Stopped => UiStrings.T("state.stopped"),
        MachineState.Starting => UiStrings.T("state.starting"),
        MachineState.Stopping => UiStrings.T("state.stopping"),
        MachineState.Paused => UiStrings.T("state.paused"),
        MachineState.Failed => UiStrings.T("state.failed"),
        _ => state.ToString()
    };

    static BadgeTone StateTone(MachineState state) => state switch
    {
        MachineState.Running => BadgeTone.Success,
        MachineState.Starting or MachineState.Stopping or MachineState.Paused => BadgeTone.Warning,
        MachineState.Failed => BadgeTone.Danger,
        _ => BadgeTone.Neutral
    };

    static CancellationTokenSource Deadline(CancellationToken token, int seconds)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(token);
        source.CancelAfter(TimeSpan.FromSeconds(seconds));
        return source;
    }

    static bool Recoverable(Exception e) => e is IOException or ChrixRpcException or ChrixProtocolException or
        OperationCanceledException or TimeoutException or UnauthorizedAccessException or PlatformNotSupportedException or
        JsonException or ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Security.SecurityException;

    static string Explain(Exception error) => error switch
    {
        ChrixRpcException { Code: -32003 } => UiStrings.T("err.unsupported"),
        ChrixRpcException { Code: -32004 } => UiStrings.T("err.not_found"),
        ChrixRpcException { Code: -32005 } => UiStrings.T("err.conflict"),
        ChrixRpcException { Code: -32602 } => UiStrings.T("err.invalid_params"),
        ChrixRpcException { Code: -32002 } => UiStrings.T("err.version"),
        ChrixRpcException e => UiStrings.F("err.rejected", e.Code),
        ChrixProtocolException or JsonException => UiStrings.T("err.invalid_response"),
        TimeoutException or OperationCanceledException => UiStrings.T("err.timeout"),
        UnauthorizedAccessException => UiStrings.T("err.denied"),
        PlatformNotSupportedException => UiStrings.T("err.platform"),
        ArgumentException => UiStrings.T("err.invalid_input"),
        _ => UiStrings.T("err.transport")
    };

    async Task<JsonElement> Mutate(MachineClient client, string method, object args,
        ChrixMachineIdentity? key, int capturedRevision, CancellationToken token)
    {
        var parameters = JsonSerializer.SerializeToElement(args, WireJson);
        Action? guard = null;
        if (host.IsWorkspace)
        {
            var policy = host.Policy ?? throw new UnauthorizedAccessException();
            guard = await policy.AuthorizeAsync(new(method, parameters, key), token) ?? throw new UnauthorizedAccessException();
        }
        token.ThrowIfCancellationRequested();
        if (disposed || capturedRevision != revision || !active || !attached ||
            (key != null && (selection != key || !Visible(key)))) throw new UnauthorizedAccessException();
        guard?.Invoke();
        return await client.CallAsync(method, parameters, token);
    }

    void Operate(string success, Func<MachineClient, int, CancellationToken, Task> work)
    {
        if (!Editing || connection?.Client is not { } client) return;
        _ = Execute();
        async Task Execute()
        {
            int rev = revision;
            using var deadline = Deadline(context.Token, 120);
            busy = true;
            UpdateControls();
            feedback.Text = UiStrings.T("common.working");
            try
            {
                await work(client, rev, deadline.Token);
                if (rev == revision) feedback.Text = success;
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (rev == revision) feedback.Text = Explain(e) + (e is OperationCanceledException or IOException or TimeoutException
                    ? UiStrings.T("common.outcome_unknown") : "");
            }
            finally { busy = false; UpdateControls(); Wake(); }
        }
    }

    void UpdateControls()
    {
        foreach (var action in actions) action.Button.IsEnabled = !disposed && action.Enabled();
        UpdatePageAvailability();
    }

    Button Command(string name, string label, Action invoke, Func<bool> enabled)
    {
        var button = new Button { Name = name, Content = label };
        button.Click += (_, _) => { if (!disposed && enabled()) invoke(); };
        actions.Add((button, enabled));
        return button;
    }

    static TextBlock Text(string text = "", string? name = null) => new()
        { Text = text, Name = name, TextWrapping = TextWrapping.Wrap };
    static TextBlock Title(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 15.5, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
        BindBrush(t, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        return t;
    }
    static TextBox Field(string name, string watermark, int maxLength, string? initial = null) => new()
        { Name = name, PlaceholderText = watermark, MaxLength = maxLength, Text = initial, MinWidth = 105, CornerRadius = Fluent2Tokens.RadiusControl };
    static StackPanel Stack(params Control[] controls)
    {
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.AddRange(controls);
        return panel;
    }
    static WrapPanel Row(params Control[] controls)
    {
        var panel = new WrapPanel { ItemSpacing = 8, LineSpacing = 6, VerticalAlignment = VerticalAlignment.Center };
        panel.Children.AddRange(controls);
        return panel;
    }
    static TabItem Tab(string header, Control content)
    {
        var item = new TabItem { Header = header, Content = content };
        item.Classes.Add("chrix-hidden-tab");
        return item;
    }
    static ScrollViewer Scroll(Control content) => new()
    {
        Content = content,
        Padding = new Thickness(24, 18, 24, 24),
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
    };
    static ListBox List(string name) => new() { Name = name, MaxHeight = 290, MinHeight = 44, Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
    static void SetItems<T>(ItemsControl control, T[] items)
    {
        if (control.ItemsSource is T[] old && old.SequenceEqual(items)) return;
        control.ItemsSource = items;
    }
    static string Display(string? value, int limit = 120) => string.IsNullOrEmpty(value) ? "—" :
        new string(value.Take(limit).Where(c => !char.IsControl(c) && CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray());
}
