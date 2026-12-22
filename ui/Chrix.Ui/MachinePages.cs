// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    static readonly string[] Architectures = ["amd64", "arm64"];

    enum MachineFilter { All, Running, Stopped }

    sealed record ImageRow(string Id, Architecture Arch, string Label, string Detail, bool IsDefault = false)
    {
        public override string ToString() => $"{Label} · {Id} · {ArchitectureName(Arch)}{Detail}";
    }

    readonly TextBlock machineDetails = Text();
    readonly TextBox createName = Field("CreateName", "", 40);
    readonly TextBox createCpus = Field("CreateCpus", "", 10);
    readonly TextBox createRam = Field("CreateRam", "", 10);
    readonly CheckBox createLive = new() { Name = "CreateLive", VerticalAlignment = VerticalAlignment.Center };
    readonly ComboBox createArch = new() { Name = "CreateArchitecture", ItemsSource = Architectures[..1], SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
    readonly ComboBox createImage = new() { Name = "CreateImage", MinWidth = 200, HorizontalAlignment = HorizontalAlignment.Stretch };
    readonly CheckBox deleteConfirm = new() { Name = "ConfirmDelete", VerticalAlignment = VerticalAlignment.Center };
    readonly ListBox imageList = List("ImageCatalog");
    readonly ComboBox browseArch = new() { Name = "BrowseArchitecture", ItemsSource = Architectures[..1], SelectedIndex = 0, MinWidth = 112 };
    readonly TextBlock imageState = Text("", "ImageState"), wizardImages = Text("", "WizardImageState");
    readonly TextBox machineSearch = Field("MachineSearch", "", 80);

    // Machines page rich visual elements
    MachineFilter machineFilter = MachineFilter.All;
    readonly TextBlock kpiTotalLabel = new(), kpiRunningLabel = new(), kpiVcpuLabel = new(), kpiRamLabel = new();
    TextBlock? kpiTotalValue, kpiTotalHint, kpiRunningValue, kpiRunningHint, kpiVcpuValue, kpiVcpuHint, kpiRamValue, kpiRamHint;
    readonly TextBlock heroName = new() { FontSize = 20, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay), TextTrimming = TextTrimming.CharacterEllipsis };
    Border? heroStatePill, heroArchChip, heroSpecChip, heroLiveChip, emptyMachinesState;
    Ellipse? heroStateDot;
    TextBlock? heroStateText, heroArchText, heroSpecText, heroLiveText;
    readonly TextBlock dirTitle = new(), emptyMachinesHeading = new(), emptyMachinesDesc = new();
    readonly TextBlock createTitle = new(), createSteps = new(), createHint = new();
    readonly TextBlock lblCreateName = new(), lblCreateArch = new(), lblCreateImage = new(), lblCreateCpus = new(), lblCreateRam = new();
    readonly TextBlock imagesCardTitle = new(), imagesCardSubtitle = new(), lblBrowseArch = new();
    Border? machineCountBadge, imageCountBadge;
    Button? startBtn, stopBtn, deleteBtn, quickTerminalBtn, quickWtBtn, defaultImageBtn, createBtn, useImageBtn;
    Button? filterAllBtn, filterRunningBtn, filterStoppedBtn;
    bool imagesCatalogMissing;
    bool imagesMore;
    int imagesCount;
    bool wizardMore, wizardMissingSelected;
    int wizardCount;
    string? lastWizardError;

    Control BuildMachines()
    {
        // KPI 4-column metric strip
        var (kpiTotalCard, tv, th) = Fluent2Controls.KpiTile(Fluent2Icons.Machines, kpiTotalLabel, "0");
        kpiTotalValue = tv; kpiTotalHint = th;
        var (kpiRunCard, rv, rh) = Fluent2Controls.KpiTile(Fluent2Icons.Play, kpiRunningLabel, "0");
        kpiRunningValue = rv; kpiRunningHint = rh;
        var (kpiCpuCard, cv, ch) = Fluent2Controls.KpiTile(Fluent2Icons.Gauge, kpiVcpuLabel, "0");
        kpiVcpuValue = cv; kpiVcpuHint = ch;
        var (kpiMemCard, mv, mh) = Fluent2Controls.KpiTile(Fluent2Icons.Memory, kpiRamLabel, "0 MiB");
        kpiRamValue = mv; kpiRamHint = mh;

        var kpiGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*,*"), ColumnSpacing = 12 };
        kpiGrid.Children.Add(kpiTotalCard);
        Grid.SetColumn(kpiRunCard, 1); kpiGrid.Children.Add(kpiRunCard);
        Grid.SetColumn(kpiCpuCard, 2); kpiGrid.Children.Add(kpiCpuCard);
        Grid.SetColumn(kpiMemCard, 3); kpiGrid.Children.Add(kpiMemCard);

        // Selected machine Hero Action Card
        BindBrush(heroName, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        var (statePill, stateDot, stateText) = Fluent2Controls.StatusPill(UiStrings.T("common.no_selection"), BadgeTone.Neutral);
        heroStatePill = statePill; heroStateDot = stateDot; heroStateText = stateText;

        (heroArchChip, heroArchText) = CreateMetaChip("—");
        (heroSpecChip, heroSpecText) = CreateMetaChip("—");
        (heroLiveChip, heroLiveText) = CreateMetaChip("—");

        var heroMeta = new WrapPanel { ItemSpacing = 8, LineSpacing = 6, VerticalAlignment = VerticalAlignment.Center, MaxWidth = 340, HorizontalAlignment = HorizontalAlignment.Right };
        heroMeta.Children.AddRange([heroStatePill, heroArchChip, heroSpecChip, heroLiveChip]);

        var heroTitleRow = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 12 };
        var heroIconBadge = new Border
        {
            Width = 38,
            Height = 38,
            CornerRadius = Fluent2Tokens.RadiusCard,
            VerticalAlignment = VerticalAlignment.Center,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Machines, 20)
        };
        BindBrush(heroIconBadge, Border.BackgroundProperty, "F2AccentSubtleBrush");
        heroTitleRow.Children.Add(heroIconBadge);
        machineDetails.FontSize = 12.5;
        BindBrush(machineDetails, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");
        var heroTextStack = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center, Children = { heroName, machineDetails } };
        Grid.SetColumn(heroTextStack, 1);
        heroTitleRow.Children.Add(heroTextStack);
        Grid.SetColumn(heroMeta, 2);
        heroTitleRow.Children.Add(heroMeta);

        startBtn = Command("StartMachine", UiStrings.T("machines.start"), () => MachineAction(MachineStart, UiStrings.T("machines.msg.started")),
            () => Editing && Selected?.State is MachineState.Stopped or MachineState.Failed);
        Fluent2Controls.StylePrimaryButton(startBtn);

        stopBtn = Command("StopMachine", UiStrings.T("machines.stop"), () => MachineAction(MachineStop, UiStrings.T("machines.msg.stopped")),
            () => Editing && Selected?.State is MachineState.Running or MachineState.Paused);
        Fluent2Controls.StyleSubtleButton(stopBtn);

        quickTerminalBtn = Command("QuickOpenTerminal", UiStrings.T("machines.quick_terminal"), () => tabs.SelectedIndex = (int)Page.Terminal,
            () => Selected?.State == MachineState.Running);
        Fluent2Controls.StyleSubtleButton(quickTerminalBtn);

        quickWtBtn = Command("QuickWindowsTerminal", UiStrings.T("common.open_wt"), () =>
        {
            if (!host.IsWorkspace) TryLaunchWindowsTerminal(Selected?.Key.Name);
        }, () => !host.IsWorkspace && Selected != null);
        Fluent2Controls.StyleSubtleButton(quickWtBtn);
        quickWtBtn.IsVisible = !host.IsWorkspace;

        deleteBtn = Command("DeleteMachine", UiStrings.T("machines.delete"), () => MachineAction(MachineDelete, UiStrings.T("machines.msg.deleted")),
            () => Editing && Selected?.State is MachineState.Stopped or MachineState.Failed && deleteConfirm.IsChecked == true);
        Fluent2Controls.StyleDangerButton(deleteBtn);
        deleteConfirm.IsCheckedChanged += (_, _) => UpdateControls();

        var heroActionsLeft = Row(startBtn, stopBtn, quickTerminalBtn, quickWtBtn);
        var heroActionsRight = Row(deleteConfirm, deleteBtn);
        var heroActionsGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        heroActionsGrid.Children.Add(heroActionsLeft);
        Grid.SetColumn(heroActionsRight, 1);
        heroActionsGrid.Children.Add(heroActionsRight);

        var heroCard = Fluent2Controls.HeroCard(new StackPanel
        {
            Spacing = 14,
            Children = { heroTitleRow, Fluent2Controls.Separator(), heroActionsGrid }
        }, new Thickness(20, 16));

        // Machine Directory Card (search + filter pills + rich MachineList)
        machineCountBadge = new Border { CornerRadius = Fluent2Tokens.RadiusPill, Padding = new Thickness(9, 3), VerticalAlignment = VerticalAlignment.Center };
        machineMessage.FontSize = 11.5;
        machineMessage.FontWeight = FontWeight.Medium;
        machineCountBadge.Child = machineMessage;
        BindBrush(machineCountBadge, Border.BackgroundProperty, "F2NeutralBgBrush");
        BindBrush(machineMessage, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");

        var searchWrap = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 8, MinWidth = 220 };
        var searchIcon = Fluent2Icons.Icon(Fluent2Icons.Search, 14, "F2TextTertiaryBrush");
        searchIcon.Margin = new Thickness(10, 0, 0, 0);
        machineSearch.BorderThickness = new Thickness(0);
        machineSearch.Background = Brushes.Transparent;
        machineSearch.Padding = new Thickness(2, 6, 8, 6);
        machineSearch.MinWidth = 170;
        machineSearch.TextChanged += (_, _) => RenderCatalog();
        searchWrap.Children.Add(searchIcon);
        Grid.SetColumn(machineSearch, 1);
        searchWrap.Children.Add(machineSearch);
        var searchFrame = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusButton,
            BorderThickness = new Thickness(1),
            Child = searchWrap
        };
        BindBrush(searchFrame, Border.BackgroundProperty, "F2InputBrush");
        BindBrush(searchFrame, Border.BorderBrushProperty, "F2InputBorderBrush");

        filterAllBtn = CreateFilterButton(MachineFilter.All);
        filterRunningBtn = CreateFilterButton(MachineFilter.Running);
        filterStoppedBtn = CreateFilterButton(MachineFilter.Stopped);
        var filterRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center, Children = { filterAllBtn, filterRunningBtn, filterStoppedBtn } };

        var dirToolbar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        dirToolbar.Children.Add(searchFrame);
        Grid.SetColumn(filterRow, 1);
        dirToolbar.Children.Add(filterRow);

        var dirHeader = Fluent2Controls.SectionHeader(dirTitle, machineCountBadge);

        machineList.ItemTemplate = CreateMachineRowTemplate();
        machineList.Resources["ListBoxItemBackgroundSelected"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundSelectedUnfocused"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundSelectedPointerOver"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        machineList.Resources["ListBoxItemBackgroundPointerOver"] = Fluent2Tokens.Fallback("F2HoverBrush");
        machineList.Styles.Add(new Avalonia.Styling.Style(x => Avalonia.Styling.Selectors.OfType<ListBoxItem>(x))
        {
            Setters =
            {
                new Avalonia.Styling.Setter(PaddingProperty, new Thickness(3, 2)),
                new Avalonia.Styling.Setter(MarginProperty, new Thickness(0, 2)),
                new Avalonia.Styling.Setter(CornerRadiusProperty, Fluent2Tokens.RadiusCard)
            }
        });

        emptyMachinesState = Fluent2Controls.EmptyState(Fluent2Icons.Machines, emptyMachinesHeading, emptyMachinesDesc);
        emptyMachinesState.IsVisible = false;

        var dirCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children = { dirHeader, dirToolbar, machineList, emptyMachinesState }
        });

        // Create New Machine Card (clean 2-column grid form)
        createArch.SelectionChanged += (_, _) => { createImage.ItemsSource = null; UpdateControls(); Wake(); };
        createLive.IsCheckedChanged += (_, _) => UpdateControls();
        createImage.ItemTemplate = CreateImageComboTemplate();

        defaultImageBtn = new Button();
        Fluent2Controls.StyleSubtleButton(defaultImageBtn);
        defaultImageBtn.Click += (_, _) => createImage.SelectedIndex = -1;

        createBtn = Command("CreateMachine", UiStrings.T("machines.create.btn"), CreateMachine, () => Editing && createArch.SelectedIndex >= 0 &&
            (createLive.IsChecked != true || Has(MachineCapabilities.LiveFork)));
        Fluent2Controls.StylePrimaryButton(createBtn);

        var row1 = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 14 };
        row1.Children.Add(LabeledField(lblCreateName, createName));
        var archField = LabeledField(lblCreateArch, createArch);
        Grid.SetColumn(archField, 1);
        row1.Children.Add(archField);

        var row2 = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        row2.Children.Add(LabeledField(lblCreateImage, createImage));
        defaultImageBtn.VerticalAlignment = VerticalAlignment.Bottom;
        Grid.SetColumn(defaultImageBtn, 1);
        row2.Children.Add(defaultImageBtn);

        wizardImages.FontSize = 11.5;
        BindBrush(wizardImages, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");

        var row3 = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,Auto"), ColumnSpacing = 14 };
        row3.Children.Add(LabeledField(lblCreateCpus, createCpus));
        var ramField = LabeledField(lblCreateRam, createRam);
        Grid.SetColumn(ramField, 1);
        row3.Children.Add(ramField);
        createLive.VerticalAlignment = VerticalAlignment.Bottom;
        createLive.Margin = new Thickness(0, 0, 0, 6);
        Grid.SetColumn(createLive, 2);
        row3.Children.Add(createLive);

        createSteps.FontSize = 12;
        BindBrush(createSteps, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");
        createHint.FontSize = 11.5;
        createHint.TextWrapping = TextWrapping.Wrap;
        BindBrush(createHint, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");

        var createFooter = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 16 };
        createHint.VerticalAlignment = VerticalAlignment.Center;
        createFooter.Children.Add(createHint);
        Grid.SetColumn(createBtn, 1);
        createFooter.Children.Add(createBtn);

        var createHeadRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { Fluent2Icons.AccentIcon(Fluent2Icons.Plus, 16), createTitle }
        };
        createTitle.FontSize = 15.5;
        createTitle.FontWeight = FontWeight.SemiBold;
        createTitle.FontFamily = new FontFamily(Fluent2Tokens.FontDisplay);
        BindBrush(createTitle, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");

        var createCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                new StackPanel { Spacing = 2, Children = { createHeadRow, createSteps } },
                Fluent2Controls.Separator(),
                row1,
                row2,
                wizardImages,
                row3,
                Fluent2Controls.Separator(),
                createFooter
            }
        });

        UpdateMachinesLocale();
        UpdateFilterButtonVisuals();
        UpdateMachinesSummary([], []);

        return Scroll(Stack(kpiGrid, heroCard, dirCard, createCard));
    }

    Control BuildImages()
    {
        browseArch.SelectionChanged += (_, _) => { imageList.ItemsSource = null; Wake(); };
        imageList.SelectionChanged += (_, _) => UpdateControls();
        imageList.ItemTemplate = CreateImageRowTemplate();
        imageList.MinHeight = 140;
        imageList.MaxHeight = 460;
        imageList.Resources["ListBoxItemBackgroundSelected"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundSelectedUnfocused"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundSelectedPointerOver"] = Fluent2Tokens.Fallback("F2AccentSubtleBrush");
        imageList.Resources["ListBoxItemBackgroundPointerOver"] = Fluent2Tokens.Fallback("F2HoverBrush");
        imageList.Styles.Add(new Avalonia.Styling.Style(x => Avalonia.Styling.Selectors.OfType<ListBoxItem>(x))
        {
            Setters =
            {
                new Avalonia.Styling.Setter(PaddingProperty, new Thickness(6, 5)),
                new Avalonia.Styling.Setter(MarginProperty, new Thickness(0, 2)),
                new Avalonia.Styling.Setter(CornerRadiusProperty, Fluent2Tokens.RadiusCard)
            }
        });

        useImageBtn = Command("UseImage", UiStrings.T("images.use"), () =>
        {
            if (imageList.SelectedItem is not ImageRow image) return;
            createArch.SelectedItem = ArchitectureName(image.Arch);
            createImage.ItemsSource = new[] { image };
            createImage.SelectedItem = image;
            tabs.SelectedIndex = (int)Page.Machines;
        }, () => Editing && Has(MachineCapabilities.ImageCatalog) && imageList.SelectedItem is ImageRow);
        Fluent2Controls.StylePrimaryButton(useImageBtn);

        imageCountBadge = new Border { CornerRadius = Fluent2Tokens.RadiusPill, Padding = new Thickness(10, 4), VerticalAlignment = VerticalAlignment.Center };
        imageState.FontSize = 11.5;
        imageState.FontWeight = FontWeight.Medium;
        imageCountBadge.Child = imageState;
        BindBrush(imageCountBadge, Border.BackgroundProperty, "F2InfoBgBrush");
        BindBrush(imageState, TextBlock.ForegroundProperty, "F2InfoBrush");

        imagesCardTitle.FontSize = 15.5;
        imagesCardTitle.FontWeight = FontWeight.SemiBold;
        imagesCardTitle.FontFamily = new FontFamily(Fluent2Tokens.FontDisplay);
        BindBrush(imagesCardTitle, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        imagesCardSubtitle.FontSize = 12;
        imagesCardSubtitle.TextWrapping = TextWrapping.Wrap;
        BindBrush(imagesCardSubtitle, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");
        lblBrowseArch.FontSize = 12.5;
        lblBrowseArch.VerticalAlignment = VerticalAlignment.Center;
        BindBrush(lblBrowseArch, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");

        var archControls = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { lblBrowseArch, browseArch, imageCountBadge }
        };

        var headerGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        headerGrid.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { Fluent2Icons.AccentIcon(Fluent2Icons.Images, 16), imagesCardTitle } },
                imagesCardSubtitle
            }
        });
        Grid.SetColumn(archControls, 1);
        headerGrid.Children.Add(archControls);

        var footer = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Children = { useImageBtn } };

        var card = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 14,
            Children = { headerGrid, Fluent2Controls.Separator(), imageList, Fluent2Controls.Separator(), footer }
        });

        imageState.Text = UiStrings.T("common.connecting");
        UpdateImagesLocale();
        return Scroll(card);
    }

    Button CreateFilterButton(MachineFilter filter)
    {
        var btn = new Button
        {
            CornerRadius = Fluent2Tokens.RadiusPill,
            Padding = new Thickness(11, 5),
            FontSize = 12,
            BorderThickness = new Thickness(1)
        };
        btn.Click += (_, _) =>
        {
            if (machineFilter == filter) return;
            machineFilter = filter;
            UpdateFilterButtonVisuals();
            RenderCatalog();
        };
        return btn;
    }

    void UpdateFilterButtonVisuals()
    {
        ApplyFilterStyle(filterAllBtn, machineFilter == MachineFilter.All, "common.filter.all");
        ApplyFilterStyle(filterRunningBtn, machineFilter == MachineFilter.Running, "common.filter.running");
        ApplyFilterStyle(filterStoppedBtn, machineFilter == MachineFilter.Stopped, "common.filter.stopped");
    }

    static void ApplyFilterStyle(Button? btn, bool selected, string labelKey)
    {
        if (btn == null) return;
        btn.Content = UiStrings.T(labelKey);
        btn.FontWeight = selected ? FontWeight.SemiBold : FontWeight.Normal;
        BindBrush(btn, Button.BackgroundProperty, selected ? "F2AccentSubtleBrush" : "F2CardAltBrush");
        BindBrush(btn, Button.BorderBrushProperty, selected ? "F2AccentBrush" : "F2BorderBrush");
        BindBrush(btn, Button.ForegroundProperty, selected ? "F2AccentBrush" : "F2TextSecondaryBrush");
    }

    static (Border Chip, TextBlock Label) CreateMetaChip(string text)
    {
        var label = new TextBlock { Text = text, FontSize = 11.5, FontWeight = FontWeight.Medium };
        var b = new Border { CornerRadius = Fluent2Tokens.RadiusControl, Padding = new Thickness(8, 3), VerticalAlignment = VerticalAlignment.Center, Child = label };
        Fluent2Controls.ApplyBadgeTone(b, null, label, BadgeTone.Neutral);
        return (b, label);
    }

    static StackPanel LabeledField(TextBlock label, Control input)
    {
        label.FontSize = 12;
        label.FontWeight = FontWeight.Medium;
        BindBrush(label, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");
        return new StackPanel { Spacing = 4, Children = { label, input } };
    }

    static FuncDataTemplate<MachineRow> CreateMachineRowTemplate() => new((row, _) =>
    {
        if (row is null) return new Border();
        var tone = StateTone(row.State);
        var dot = new Ellipse { Width = 8, Height = 8, VerticalAlignment = VerticalAlignment.Center };
        var (pill, pillDot, pillText) = Fluent2Controls.StatusPill(StateText(row.State), tone);
        pill.Padding = new Thickness(8, 2);
        pillDot.Width = 6; pillDot.Height = 6;
        pillText.FontSize = 11;

        var name = new TextBlock { Text = row.Key.Name, FontSize = 14, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        BindBrush(name, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");

        var imageCaption = new TextBlock
        {
            Text = Display(row.Image, 110),
            FontSize = 11.5,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        BindBrush(imageCaption, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");

        var topLine = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { name, pill }
        };

        var badges = new WrapPanel { ItemSpacing = 6, LineSpacing = 4, VerticalAlignment = VerticalAlignment.Center, MaxWidth = 280, HorizontalAlignment = HorizontalAlignment.Right };
        badges.Children.AddRange([
            Fluent2Controls.Chip(ArchitectureName(row.Arch), BadgeTone.Info),
            Fluent2Controls.Chip($"{row.Cpus} vCPU", BadgeTone.Neutral),
            Fluent2Controls.Chip($"{row.RamMiB} MiB", BadgeTone.Neutral),
            Fluent2Controls.Chip(UiStrings.T(row.Live ? "common.live" : "common.cold"), row.Live ? BadgeTone.Accent : BadgeTone.Neutral)
        ]);

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 12 };
        BindBrush(dot, Shape.FillProperty, tone switch
        {
            BadgeTone.Success => "F2SuccessBrush",
            BadgeTone.Warning => "F2WarningBrush",
            BadgeTone.Danger => "F2DangerBrush",
            _ => "F2TextTertiaryBrush"
        });
        grid.Children.Add(dot);

        var center = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { topLine, imageCaption } };
        Grid.SetColumn(center, 1);
        grid.Children.Add(center);

        Grid.SetColumn(badges, 2);
        grid.Children.Add(badges);

        var border = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 9),
            Child = grid
        };
        BindBrush(border, Border.BorderBrushProperty, "F2BorderBrush");
        BindBrush(border, Border.BackgroundProperty, "F2CardAltBrush");
        return border;
    });

    static FuncDataTemplate<ImageRow> CreateImageRowTemplate() => new((row, _) =>
    {
        if (row is null) return new Border();
        var iconBox = new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = Fluent2Tokens.RadiusCard,
            VerticalAlignment = VerticalAlignment.Center,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Images, 18)
        };
        BindBrush(iconBox, Border.BackgroundProperty, "F2AccentSubtleBrush");

        var title = new TextBlock { Text = row.Label, FontSize = 14, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        BindBrush(title, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { title } };
        if (row.IsDefault) head.Children.Add(Fluent2Controls.Chip(UiStrings.T("common.default"), BadgeTone.Success));

        var idText = new TextBlock
        {
            Text = row.Id,
            FontSize = 11.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        BindBrush(idText, TextBlock.ForegroundProperty, "F2TextSecondaryBrush");

        var detail = string.IsNullOrEmpty(row.Detail) ? null : new TextBlock
        {
            Text = row.Detail.TrimStart(' ', '·'),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap
        };
        if (detail != null) BindBrush(detail, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");

        var info = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { head, idText } };
        if (detail != null) info.Children.Add(detail);

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 12 };
        grid.Children.Add(iconBox);
        Grid.SetColumn(info, 1);
        grid.Children.Add(info);
        var archChip = Fluent2Controls.Chip(ArchitectureName(row.Arch), BadgeTone.Info);
        archChip.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(archChip, 2);
        grid.Children.Add(archChip);

        var border = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 9),
            Child = grid
        };
        BindBrush(border, Border.BorderBrushProperty, "F2BorderBrush");
        BindBrush(border, Border.BackgroundProperty, "F2CardAltBrush");
        return border;
    });

    static FuncDataTemplate<ImageRow> CreateImageComboTemplate() => new((row, _) =>
    {
        if (row is null) return new TextBlock();
        var stack = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        var lbl = new TextBlock { Text = row.Label, FontSize = 12.5, FontWeight = FontWeight.Medium, VerticalAlignment = VerticalAlignment.Center };
        BindBrush(lbl, TextBlock.ForegroundProperty, "F2TextPrimaryBrush");
        var id = new TextBlock
        {
            Text = row.Id,
            FontSize = 11.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        BindBrush(id, TextBlock.ForegroundProperty, "F2TextTertiaryBrush");
        stack.Children.AddRange([lbl, id]);
        return stack;
    });

    MachineRow[] FilterMachines(MachineRow[] visibleRows)
    {
        var query = machineSearch.Text?.Trim();
        bool hasQuery = !string.IsNullOrEmpty(query);
        if (!hasQuery && machineFilter == MachineFilter.All) return visibleRows;

        return visibleRows.Where(row =>
        {
            bool stateOk = machineFilter switch
            {
                MachineFilter.Running => row.State == MachineState.Running,
                MachineFilter.Stopped => row.State is MachineState.Stopped or MachineState.Failed,
                _ => true
            };
            if (!stateOk) return false;
            if (!hasQuery) return true;
            return row.Key.Name.Contains(query!, StringComparison.OrdinalIgnoreCase) ||
                   row.Image.Contains(query!, StringComparison.OrdinalIgnoreCase);
        }).ToArray();
    }

    void UpdateMachinesSummary(MachineRow[] visibleRows, MachineRow[] filteredRows)
    {
        if (kpiTotalValue == null) return;
        int total = visibleRows.Length;
        int running = visibleRows.Count(r => r.State == MachineState.Running);
        int stopped = visibleRows.Count(r => r.State is MachineState.Stopped or MachineState.Failed);
        int totalVcpu = visibleRows.Sum(r => r.Cpus);
        int runningVcpu = visibleRows.Where(r => r.State == MachineState.Running).Sum(r => r.Cpus);
        long totalRam = visibleRows.Sum(r => (long)r.RamMiB);
        long runningRam = visibleRows.Where(r => r.State == MachineState.Running).Sum(r => (long)r.RamMiB);

        kpiTotalValue.Text = total.ToString(CultureInfo.InvariantCulture);
        kpiTotalHint!.Text = UiStrings.F("common.count.machines", stopped) + " · " + UiStrings.T("state.stopped");
        kpiRunningValue!.Text = running.ToString(CultureInfo.InvariantCulture);
        kpiRunningHint!.Text = total == 0 ? "—" : $"{running}/{total}";
        kpiVcpuValue!.Text = totalVcpu.ToString(CultureInfo.InvariantCulture);
        kpiVcpuHint!.Text = ChrixUiPreferences.IsChinese ? $"{runningVcpu} 核运行中" : $"{runningVcpu} vCPU running";
        kpiRamValue!.Text = FormatMemoryMiB(totalRam);
        kpiRamHint!.Text = FormatMemoryMiB(runningRam) + " " + UiStrings.T("state.running");

        if (emptyMachinesState != null) emptyMachinesState.IsVisible = filteredRows.Length == 0;

        var selected = Selected;
        if (selected == null)
        {
            heroName.Text = UiStrings.T("common.no_selection");
            if (heroStatePill != null && heroStateDot != null && heroStateText != null)
            {
                heroStateText.Text = "—";
                Fluent2Controls.ApplyBadgeTone(heroStatePill, heroStateDot, heroStateText, BadgeTone.Neutral);
            }
            if (heroArchText != null) heroArchText.Text = "—";
            if (heroSpecText != null) heroSpecText.Text = "—";
            if (heroLiveText != null && heroLiveChip != null)
            {
                heroLiveText.Text = "—";
                Fluent2Controls.ApplyBadgeTone(heroLiveChip, null, heroLiveText, BadgeTone.Neutral);
            }
        }
        else
        {
            heroName.Text = selected.Key.Name;
            if (heroStatePill != null && heroStateDot != null && heroStateText != null)
            {
                heroStateText.Text = StateText(selected.State);
                Fluent2Controls.ApplyBadgeTone(heroStatePill, heroStateDot, heroStateText, StateTone(selected.State));
            }
            if (heroArchText != null && heroArchChip != null)
            {
                heroArchText.Text = ArchitectureName(selected.Arch);
                Fluent2Controls.ApplyBadgeTone(heroArchChip, null, heroArchText, BadgeTone.Info);
            }
            if (heroSpecText != null) heroSpecText.Text = $"{selected.Cpus} vCPU · {selected.RamMiB} MiB";
            if (heroLiveText != null && heroLiveChip != null)
            {
                heroLiveText.Text = UiStrings.T(selected.Live ? "common.live" : "common.cold");
                Fluent2Controls.ApplyBadgeTone(heroLiveChip, null, heroLiveText, selected.Live ? BadgeTone.Accent : BadgeTone.Neutral);
            }
        }
    }

    static string FormatMemoryMiB(long mib) => mib >= 1024
        ? $"{(mib / 1024.0).ToString("0.#", CultureInfo.InvariantCulture)} GiB"
        : $"{mib.ToString(CultureInfo.InvariantCulture)} MiB";

    void UpdateMachinesAvailability()
    {
        var selected = Selected;
        machineDetails.Text = selected is null
            ? UiStrings.T("common.select_left")
            : UiStrings.F("machines.image_label", Display(selected.Image, 140));
        SyncArchitectureChoice(createArch);
        SyncArchitectureChoice(browseArch);
        createLive.IsEnabled = Editing && Has(MachineCapabilities.LiveFork);
        if (quickWtBtn != null) quickWtBtn.IsVisible = !host.IsWorkspace;
    }

    void RefreshMachineTemplates()
    {
        machineList.ItemTemplate = CreateMachineRowTemplate();
        imageList.ItemTemplate = CreateImageRowTemplate();
        createImage.ItemTemplate = CreateImageComboTemplate();
    }

    void UpdateMachinesLocale()
    {
        kpiTotalLabel.Text = UiStrings.T("machines.kpi.total");
        kpiRunningLabel.Text = UiStrings.T("machines.kpi.running");
        kpiVcpuLabel.Text = UiStrings.T("machines.kpi.vcpu");
        kpiRamLabel.Text = UiStrings.T("machines.kpi.ram");

        dirTitle.Text = ChrixUiPreferences.IsChinese ? "机器列表" : "Machine fleet";
        machineSearch.PlaceholderText = UiStrings.T("common.search");
        UpdateFilterButtonVisuals();
        emptyMachinesHeading.Text = UiStrings.T("machines.msg.empty_title");
        emptyMachinesDesc.Text = UiStrings.T("machines.msg.empty_desc");

        deleteConfirm.Content = UiStrings.T("machines.confirm_delete");
        if (startBtn != null) Fluent2Controls.ButtonWithIcon(startBtn, Fluent2Icons.Play, UiStrings.T("machines.start"), accent: true);
        if (stopBtn != null) Fluent2Controls.ButtonWithIcon(stopBtn, Fluent2Icons.Stop, UiStrings.T("machines.stop"));
        if (quickTerminalBtn != null) Fluent2Controls.ButtonWithIcon(quickTerminalBtn, Fluent2Icons.Terminal, UiStrings.T("machines.quick_terminal"));
        if (quickWtBtn != null) Fluent2Controls.ButtonWithIcon(quickWtBtn, Fluent2Icons.External, UiStrings.T("common.open_wt"));
        if (deleteBtn != null) Fluent2Controls.ButtonWithIcon(deleteBtn, Fluent2Icons.Trash, UiStrings.T("machines.delete"));

        createTitle.Text = UiStrings.T("machines.create.title");
        createSteps.Text = UiStrings.T("machines.create.steps");
        lblCreateName.Text = UiStrings.T("machines.create.name");
        createName.PlaceholderText = UiStrings.T("machines.create.name");
        lblCreateArch.Text = UiStrings.T("images.arch");
        lblCreateImage.Text = UiStrings.T("images.title");
        createImage.PlaceholderText = UiStrings.T("machines.create.default_image");
        lblCreateCpus.Text = UiStrings.T("machines.create.cpus");
        createCpus.PlaceholderText = UiStrings.T("machines.create.cpus");
        lblCreateRam.Text = UiStrings.T("machines.create.ram");
        createRam.PlaceholderText = UiStrings.T("machines.create.ram");
        createLive.Content = UiStrings.T("machines.create.live");
        createHint.Text = UiStrings.T("machines.create.hint");
        if (defaultImageBtn != null) defaultImageBtn.Content = UiStrings.T("machines.create.use_default");
        if (createBtn != null) Fluent2Controls.ButtonWithIcon(createBtn, Fluent2Icons.Plus, UiStrings.T("machines.create.btn"), accent: true);

        if (imagesCatalogMissing) wizardImages.Text = UiStrings.T("images.wizard_unavailable");
        else if (lastWizardError != null) wizardImages.Text = lastWizardError + UiStrings.T("images.no_sub");
        else if (wizardMissingSelected) wizardImages.Text = UiStrings.T("images.wizard_missing");
        else if (wizardCount > 0) wizardImages.Text = PageCount(wizardCount, ChrixUiPreferences.IsChinese ? "个目录镜像" : "catalog image(s)", wizardMore);

        UpdateMachinesAvailability();
    }

    void UpdateImagesLocale()
    {
        imagesCardTitle.Text = UiStrings.T("images.title");
        imagesCardSubtitle.Text = UiStrings.T("images.subtitle");
        lblBrowseArch.Text = UiStrings.T("images.arch");
        if (useImageBtn != null) Fluent2Controls.ButtonWithIcon(useImageBtn, Fluent2Icons.Check, UiStrings.T("images.use"), accent: true);
        if (imagesCatalogMissing) imageState.Text = UiStrings.T("images.unavailable");
        else if (imagesCount > 0) imageState.Text = PageCount(imagesCount, ChrixUiPreferences.IsChinese ? "个镜像" : "image(s)", imagesMore);
    }

    void CreateMachine()
    {
        var name = createName.Text?.Trim();
        if (!ValidName(name) || !OptionalPositive(createCpus, out var cpus) || !OptionalPositive(createRam, out var ram))
        { feedback.Text = UiStrings.T("machines.msg.invalid_input"); return; }
        var arch = SelectedArch(createArch);
        var args = new MachineCreateParams
        {
            Name = name!,
            Arch = arch,
            Cpus = cpus,
            RamMiB = ram,
            Image = (createImage.SelectedItem as ImageRow)?.Id,
            Live = createLive.IsChecked == true ? true : null
        };
        Operate(UiStrings.T("machines.msg.created"), async (client, rev, token) =>
        {
            var made = Identity(Decode<Machine>(await Mutate(client, MachineCreate, args, null, rev, token)));
            if (made.Name != args.Name) throw new System.Text.Json.JsonException("Unexpected create result identity.");
            if (rev == revision && Visible(made)) focusAfterRefresh = made;
        });
    }

    void MachineAction(string method, string success)
    {
        if (Selected is not { } selected) return;
        var key = selected.Key;
        Operate(success, async (client, rev, token) =>
        {
            _ = await Mutate(client, method, new { key.Name, expectedId = key.InstanceId }, key, rev, token);
            if (rev == revision && method == MachineDelete) deleteConfirm.IsChecked = false;
        });
    }

    static Architecture SelectedArch(ComboBox selector) => Equals(selector.SelectedItem, "arm64") ? Architecture.Arm64 : Architecture.Amd64;

    static bool OptionalPositive(TextBox textBox, out int? value)
    {
        value = null;
        var text = textBox.Text?.Trim();
        if (string.IsNullOrEmpty(text)) return true;
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n <= 0) return false;
        value = n;
        return true;
    }

    async Task LoadImages(MachineClient client, bool wizard, int rev, CancellationToken token)
    {
        var selector = wizard ? createArch : browseArch;
        var page = wizard ? Page.Machines : Page.Images;
        if (!client.Supports(MachineCapabilities.ImageCatalog))
        {
            imagesCatalogMissing = true;
            lastWizardError = null;
            imageState.Text = UiStrings.T("images.unavailable");
            wizardImages.Text = UiStrings.T("images.wizard_unavailable");
            imageList.ItemsSource = null;
            return;
        }
        imagesCatalogMissing = false;
        var arch = SelectedArch(selector);
        var result = await ReadPages<Chrix.Sdk.Generated.Image>(client, MachineMethods.ImageList, cursor => new ImageListParams { Arch = arch, Cursor = cursor, Limit = 64 },
            json => { var items = Decode<Chrix.Sdk.Generated.ImageList>(json); return (items.Images, items.Cursor); }, token);
        if (!IsCurrent(client, page, rev, token) || arch != SelectedArch(selector)) return;
        var rows = result.Items.Select(i => new ImageRow(i.ImageValue, i.Arch, Display(i.Label),
            string.IsNullOrEmpty(i.Description) ? (i.Default == true ? $" · {UiStrings.T("common.default")}" : "") : $" · {Display(i.Description, 220)}",
            i.Default == true)).ToArray();
        if (wizard)
        {
            var old = createImage.SelectedItem as ImageRow;
            bool missing = old != null && !rows.Any(r => r.Id == old.Id);
            SetItems(createImage, missing ? [.. rows, old!] : rows);
            createImage.SelectedItem = ((IEnumerable<ImageRow>)createImage.ItemsSource!).FirstOrDefault(r => r.Id == old?.Id);
            lastWizardError = null;
            wizardMissingSelected = missing;
            wizardCount = rows.Length;
            wizardMore = result.More;
            wizardImages.Text = missing ? UiStrings.T("images.wizard_missing")
                : PageCount(rows.Length, ChrixUiPreferences.IsChinese ? "个目录镜像" : "catalog image(s)", result.More);
        }
        else
        {
            var old = (imageList.SelectedItem as ImageRow)?.Id;
            SetItems(imageList, rows);
            imageList.SelectedItem = ((IEnumerable<ImageRow>)imageList.ItemsSource!).FirstOrDefault(r => r.Id == old);
            imagesCount = rows.Length;
            imagesMore = result.More;
            imageState.Text = PageCount(rows.Length, ChrixUiPreferences.IsChinese ? "个镜像" : "image(s)", result.More);
        }
    }

    static string PageCount(int count, string kind, bool more) => more
        ? UiStrings.F("common.page_count_more", count, kind)
        : UiStrings.F("common.page_count", count, kind);

    static async Task<(T[] Items, bool More)> ReadPages<T>(MachineClient client, string method, Func<string?, object> args,
        Func<System.Text.Json.JsonElement, (IReadOnlyList<T> Items, string? Next)> decode, CancellationToken token)
    {
        var items = new List<T>();
        string? cursor = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < 4; ++i)
        {
            var page = decode(await Read<System.Text.Json.JsonElement>(client, method, args(cursor), token));
            if (page.Items.Count > 64) throw new System.Text.Json.JsonException("Invalid page size.");
            items.AddRange(page.Items);
            cursor = page.Next;
            if (cursor is null) return (items.ToArray(), false);
            if (!seen.Add(cursor)) throw new System.Text.Json.JsonException("Repeated paging cursor.");
        }
        return (items.ToArray(), true);
    }
}
