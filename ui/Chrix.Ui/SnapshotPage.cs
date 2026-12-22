// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    sealed record SavedCheckpoint(string Tag, SnapshotKind Kind, string CreatedAt)
    {
        public override string ToString() => $"{Tag}  ·  {Kind}  ·  {CreatedAt}";
    }

    sealed record BranchRow(ChrixMachineIdentity Key, int Depth, string? Parent, string? Tag, SnapshotKind? Kind)
    {
        public override string ToString() => new string(' ', Math.Min(Depth, 12) * 3) +
            (Parent == null ? Key.Name : $"└ {Key.Name}  ←  {Parent}{(Tag == null ? "" : $" / {Tag}")}  ({Kind})");
    }

    readonly TextBlock snapshotState = Text("", "SnapshotState");
    readonly ListBox checkpoints = List("Checkpoints"), branches = List("BranchTree");
    readonly TextBox checkpointTag = Field("CheckpointTag", "", 40),
        forkTarget = Field("BranchName", "", 40);
    readonly CheckBox snapshotLive = new() { Name = "SnapshotLive" },
        dropConfirm = new() { Name = "ConfirmDrop" };

    // Localized Fluent 2 chrome handles
    Border? snapshotInfoBar;
    TextBlock? snapPageTitle, snapPageSubtitle, snapCkptCardTitle, snapCkptCountText, snapCkptHint,
        snapBranchCardTitle, snapBranchHint, snapSelectedTitle, snapSelectedValue,
        snapTreeCardTitle, snapEmptyCkpts, snapEmptyBranches;
    TextBlock? btnCheckpointText, btnDropText, btnForkText, btnRestoreText, btnSwitchBranchText;
    Border? snapSelectedBadge;

    Control BuildSnapshots()
    {
        snapshotLive.IsCheckedChanged += (_, _) => UpdateControls();
        dropConfirm.IsCheckedChanged += (_, _) => UpdateControls();
        checkpoints.SelectionChanged += (_, _) => UpdateControls();
        branches.SelectionChanged += (_, _) => UpdateControls();

        checkpoints.MinHeight = 148;
        checkpoints.MaxHeight = 290;
        checkpoints.Background = Brushes.Transparent;
        checkpoints.BorderThickness = new Thickness(0);
        checkpoints.ItemTemplate = BuildCheckpointTemplate();

        branches.MinHeight = 128;
        branches.MaxHeight = 290;
        branches.Background = Brushes.Transparent;
        branches.BorderThickness = new Thickness(0);
        branches.ItemTemplate = BuildBranchTemplate();

        checkpointTag.HorizontalAlignment = HorizontalAlignment.Stretch;
        forkTarget.HorizontalAlignment = HorizontalAlignment.Stretch;

        // Page header
        snapPageTitle = new TextBlock { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
        snapPageTitle.Bind(TextBlock.ForegroundProperty, snapPageTitle.GetResourceObservable("F2TextPrimaryBrush"));
        snapPageSubtitle = new TextBlock { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
        snapPageSubtitle.Bind(TextBlock.ForegroundProperty, snapPageSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        var header = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Children =
            {
                new Border
                {
                    Width = 38,
                    Height = 38,
                    CornerRadius = Fluent2Tokens.RadiusCard,
                    Child = Fluent2Icons.AccentIcon(Fluent2Icons.Branch, 20),
                    VerticalAlignment = VerticalAlignment.Center
                }.Also(b => b.Bind(Border.BackgroundProperty, b.GetResourceObservable("F2AccentSubtleBrush"))),
                new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { snapPageTitle, snapPageSubtitle } }
            }
        };

        snapshotInfoBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, snapshotState, BadgeTone.Info);

        // Left card: Checkpoints
        snapCkptCardTitle = CardHeading();
        snapCkptCountText = new TextBlock { FontSize = 11.5, FontWeight = FontWeight.Medium, VerticalAlignment = VerticalAlignment.Center };
        snapCkptCountText.Bind(TextBlock.ForegroundProperty, snapCkptCountText.GetResourceObservable("F2TextSecondaryBrush"));
        var ckptHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        ckptHeader.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Record, 16, "F2AccentBrush"));
        Grid.SetColumn(snapCkptCardTitle, 1);
        ckptHeader.Children.Add(snapCkptCardTitle);
        var ckptCountBadge = new Border { CornerRadius = Fluent2Tokens.RadiusPill, Padding = new Thickness(8, 2), Child = snapCkptCountText };
        ckptCountBadge.Bind(Border.BackgroundProperty, ckptCountBadge.GetResourceObservable("F2NeutralBgBrush"));
        Grid.SetColumn(ckptCountBadge, 2);
        ckptHeader.Children.Add(ckptCountBadge);

        snapEmptyCkpts = MutedText(12);
        snapEmptyCkpts.HorizontalAlignment = HorizontalAlignment.Center;
        snapEmptyCkpts.Margin = new Thickness(0, 14);

        var (btnCheckpoint, ckptLabel) = MakeSnapButton("Checkpoint", Fluent2Icons.Plus, SaveCheckpoint, CanCapture, ButtonKind.Primary);
        btnCheckpointText = ckptLabel;
        var (btnDrop, dropLabel) = MakeSnapButton("DropCheckpoint", Fluent2Icons.Trash, () => SavedOperation(false),
            () => Editing && Has(MachineCapabilities.Snapshots) && Selected != null && checkpoints.SelectedItem is SavedCheckpoint && dropConfirm.IsChecked == true,
            ButtonKind.Danger);
        btnDropText = dropLabel;

        snapCkptHint = MutedText(11.5);

        var ckptListHost = new Grid { Children = { checkpoints, snapEmptyCkpts } };
        var ckptCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                ckptHeader,
                ckptListHost,
                Fluent2Controls.Separator(),
                new Grid
                {
                    ColumnDefinitions = new ColumnDefinitions("*,Auto"),
                    ColumnSpacing = 8,
                    Children = { checkpointTag, snapshotLive.Also(c => Grid.SetColumn(c, 1)) }
                },
                Row(btnCheckpoint),
                snapCkptHint,
                Fluent2Controls.Separator(),
                new WrapPanel
                {
                    ItemSpacing = 10,
                    LineSpacing = 8,
                    Children = { dropConfirm, btnDrop }
                }
            }
        });

        // Right card: Branch & Restore
        snapBranchCardTitle = CardHeading();
        var branchHeader = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { Fluent2Icons.Icon(Fluent2Icons.Branch, 16, "F2AccentBrush"), snapBranchCardTitle }
        };

        var (btnFork, forkLabel) = MakeSnapButton("Fork", Fluent2Icons.Branch, ForkMachine, CanCapture, ButtonKind.Primary);
        btnForkText = forkLabel;
        var (btnRestore, restoreLabel) = MakeSnapButton("Restore", Fluent2Icons.Refresh, () => SavedOperation(true),
            () => Editing && Has(MachineCapabilities.Snapshots) && Selected != null && checkpoints.SelectedItem is SavedCheckpoint saved &&
                (saved.Kind != SnapshotKind.Live || Has(MachineCapabilities.LiveFork)),
            ButtonKind.Subtle);
        btnRestoreText = restoreLabel;

        snapBranchHint = MutedText(11.5);
        snapSelectedTitle = MutedText(11.5);
        snapSelectedValue = new TextBlock { FontSize = 13, FontWeight = FontWeight.Medium, TextWrapping = TextWrapping.Wrap };
        snapSelectedValue.Bind(TextBlock.ForegroundProperty, snapSelectedValue.GetResourceObservable("F2TextPrimaryBrush"));
        snapSelectedBadge = Fluent2Controls.Card(new StackPanel { Spacing = 4, Children = { snapSelectedTitle, snapSelectedValue } }, new Thickness(12, 10), alt: true);

        var branchCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                branchHeader,
                forkTarget,
                Row(btnFork, btnRestore),
                snapBranchHint,
                Fluent2Controls.Separator(),
                snapSelectedBadge
            }
        });

        var topGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            ColumnSpacing = 14
        };
        Grid.SetColumn(branchCard, 1);
        topGrid.Children.AddRange([ckptCard, branchCard]);

        // Full-width card: Fork tree
        snapTreeCardTitle = CardHeading();
        var (btnSwitch, switchLabel) = MakeSnapButton("SwitchBranch", Fluent2Icons.External, () =>
        {
            if (branches.SelectedItem is BranchRow node && catalog.Any(row => row.Key == node.Key) && Visible(node.Key))
            {
                SelectMachine(node.Key);
                RenderCatalog();
            }
        }, () => Ready && branches.SelectedItem is BranchRow, ButtonKind.Subtle);
        btnSwitchBranchText = switchLabel;

        var treeHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        treeHeader.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Branch, 16, "F2AccentBrush"));
        Grid.SetColumn(snapTreeCardTitle, 1);
        treeHeader.Children.Add(snapTreeCardTitle);
        Grid.SetColumn(btnSwitch, 2);
        treeHeader.Children.Add(btnSwitch);

        snapEmptyBranches = MutedText(12);
        snapEmptyBranches.HorizontalAlignment = HorizontalAlignment.Center;
        snapEmptyBranches.Margin = new Thickness(0, 14);

        var treeCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children = { treeHeader, new Grid { Children = { branches, snapEmptyBranches } } }
        });

        var root = new StackPanel
        {
            Spacing = 14,
            Children = { snapshotInfoBar, topGrid, treeCard }
        };

        UpdateSnapshotsLocale();
        snapshotState.Text = UiStrings.T("snap.waiting");
        return Scroll(root);
    }

    enum ButtonKind { Primary, Subtle, Danger }

    (Button Button, TextBlock Label) MakeSnapButton(string name, string iconPath, Action invoke, Func<bool> enabled, ButtonKind kind)
    {
        var btn = Command(name, name, invoke, enabled);
        switch (kind)
        {
            case ButtonKind.Primary: Fluent2Controls.StylePrimaryButton(btn); break;
            case ButtonKind.Danger: Fluent2Controls.StyleDangerButton(btn); break;
            default: Fluent2Controls.StyleSubtleButton(btn); break;
        }
        var iconKey = kind switch
        {
            ButtonKind.Primary => "F2AccentTextBrush",
            ButtonKind.Danger => "F2DangerBrush",
            _ => "F2TextPrimaryBrush"
        };
        var icon = Fluent2Icons.Icon(iconPath, 14, iconKey);
        var label = new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center };
        btn.Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, Children = { icon, label } };
        return (btn, label);
    }

    IDataTemplate BuildCheckpointTemplate() => new FuncDataTemplate<SavedCheckpoint>((item, _) =>
    {
        if (item == null) return new Panel();
        bool live = item.Kind == SnapshotKind.Live;
        var tagText = new TextBlock
        {
            Text = Display(item.Tag, 48),
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center
        };
        tagText.Bind(TextBlock.ForegroundProperty, tagText.GetResourceObservable("F2TextPrimaryBrush"));
        var chip = Fluent2Controls.Chip(live ? UiStrings.T("snap.kind.live") : UiStrings.T("snap.kind.cold"),
            live ? BadgeTone.Success : BadgeTone.Info);
        var stamp = new TextBlock
        {
            Text = item.CreatedAt,
            FontSize = 11.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono)
        };
        stamp.Bind(TextBlock.ForegroundProperty, stamp.GetResourceObservable("F2TextTertiaryBrush"));

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 10 };
        grid.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Record, 14, live ? "F2SuccessBrush" : "F2InfoBrush"));
        var info = new StackPanel { Spacing = 2, Children = { tagText, stamp } };
        Grid.SetColumn(info, 1);
        grid.Children.Add(info);
        chip.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(chip, 2);
        grid.Children.Add(chip);
        return new Border { Padding = new Thickness(6, 5), Child = grid };
    });

    IDataTemplate BuildBranchTemplate() => new FuncDataTemplate<BranchRow>((node, _) =>
    {
        if (node == null) return new Panel();
        double indent = Math.Min(node.Depth, 10) * 20;
        bool hasParent = node.Parent != null;
        var nameText = new TextBlock
        {
            Text = Display(node.Key.Name, 40),
            FontSize = 13,
            FontWeight = node.Key == selection ? FontWeight.SemiBold : FontWeight.Medium,
            VerticalAlignment = VerticalAlignment.Center
        };
        nameText.Bind(TextBlock.ForegroundProperty, nameText.GetResourceObservable("F2TextPrimaryBrush"));

        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Margin = new Thickness(indent, 0, 0, 0),
            Children =
            {
                Fluent2Icons.Icon(hasParent ? Fluent2Icons.Branch : Fluent2Icons.Machines, 14,
                    node.Key == selection ? "F2AccentBrush" : "F2TextSecondaryBrush"),
                nameText
            }
        };

        if (hasParent)
        {
            var meta = new TextBlock
            {
                Text = $"← {Display(node.Parent, 40)}{(node.Tag == null ? "" : $" / {node.Tag}")}",
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            meta.Bind(TextBlock.ForegroundProperty, meta.GetResourceObservable("F2TextTertiaryBrush"));
            row.Children.Add(meta);
        }

        var container = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        container.Children.Add(row);
        if (node.Kind is { } kind)
        {
            bool live = kind == SnapshotKind.Live;
            var chip = Fluent2Controls.Chip(live ? UiStrings.T("snap.kind.live") : UiStrings.T("snap.kind.cold"),
                live ? BadgeTone.Success : BadgeTone.Info);
            chip.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(chip, 1);
            container.Children.Add(chip);
        }
        return new Border { Padding = new Thickness(6, 5), Child = container };
    });

    bool CanCapture() => Editing && Has(MachineCapabilities.Snapshots) && Selected is { } selected &&
        (snapshotLive.IsChecked == true
            ? Has(MachineCapabilities.LiveFork) && selected.Live && selected.State == MachineState.Running
            : selected.State is MachineState.Stopped or MachineState.Failed);

    SnapshotKind CaptureKind => snapshotLive.IsChecked == true ? SnapshotKind.Live : SnapshotKind.Cold;

    void SaveCheckpoint()
    {
        if (Selected is not { } selectionRow) return;
        var tag = checkpointTag.Text?.Trim();
        if (!ValidName(tag)) { feedback.Text = UiStrings.T("snap.invalid_tag"); return; }
        var k = selectionRow.Key;
        var request = new SnapshotCheckpointParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = tag!, Kind = CaptureKind };
        Operate(UiStrings.T("snap.created"), async (client, rev, token) =>
            _ = await Mutate(client, SnapshotCheckpoint, request, k, rev, token));
    }

    void ForkMachine()
    {
        if (Selected is not { } selectionRow) return;
        var k = selectionRow.Key;
        var target = forkTarget.Text?.Trim();
        if (!ValidName(target) || target == k.Name) { feedback.Text = UiStrings.T("snap.invalid_target"); return; }
        var request = new SnapshotForkParams { Name = k.Name, ExpectedId = k.InstanceId, Target = target!, Kind = CaptureKind };
        BranchOperation(k, SnapshotFork, request, target!);
    }

    void SavedOperation(bool restore)
    {
        if (Selected is not { } selectionRow || checkpoints.SelectedItem is not SavedCheckpoint selected) return;
        var k = selectionRow.Key;
        if (restore)
        {
            var target = forkTarget.Text?.Trim();
            if (!ValidName(target) || target == k.Name) { feedback.Text = UiStrings.T("snap.invalid_target"); return; }
            BranchOperation(k, SnapshotRestore,
                new SnapshotRestoreParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = selected.Tag, Target = target! }, target!);
            return;
        }
        Operate(UiStrings.T("snap.dropped"), async (client, rev, token) =>
        {
            _ = await Mutate(client, SnapshotDrop, new SnapshotDropParams { Name = k.Name, ExpectedId = k.InstanceId, Tag = selected.Tag }, k, rev, token);
            if (rev == revision) dropConfirm.IsChecked = false;
        });
    }

    void BranchOperation(ChrixMachineIdentity source, string method, object request, string target)
    {
        Operate(UiStrings.F("snap.branched", target), async (client, rev, token) =>
        {
            var result = Identity(Decode<Machine>(await Mutate(client, method, request, source, rev, token)));
            if (result.Name != target || result.InstanceId == source.InstanceId)
                throw new JsonException("Invalid branch identity in response.");
        });
    }

    async Task LoadSnapshots(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        if (!Has(MachineCapabilities.Snapshots))
        {
            snapshotState.Text = UiStrings.T("snap.unavailable");
            if (snapshotInfoBar != null) Fluent2Controls.SetInfoBarTone(snapshotInfoBar, BadgeTone.Warning);
            SetItems(checkpoints, Array.Empty<SavedCheckpoint>());
            SetItems(branches, Array.Empty<BranchRow>());
            UpdateSnapshotsAvailability();
            return;
        }
        var key = machine?.Key;
        (Snapshot[] Items, bool More) saved = ([], false);
        if (key != null)
            saved = await ReadPages<Snapshot>(client, MachineMethods.SnapshotList, cursor => new SnapshotListParams
                { Name = key.Name, ExpectedId = key.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                { var list = Decode<Chrix.Sdk.Generated.SnapshotList>(json); return (list.Snapshots, list.Cursor); }, token);
        (BranchNode[] Items, bool More) tree = ([], false);
        if (IsFullView || key != null)
            tree = await ReadPages<BranchNode>(client, SnapshotTree, cursor => new SnapshotTreeParams
                { Name = IsFullView ? null : key?.Name, ExpectedId = IsFullView ? null : key?.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                { var list = Decode<BranchTree>(json); return (list.Nodes, list.Cursor); }, token);
        if (!IsCurrent(client, Page.Snapshots, rev, token)) return;
        var known = catalog.Where(x => Visible(x.Key)).ToDictionary(x => x.Key.Name, x => x.Key, StringComparer.Ordinal);
        var nodes = tree.Items.Where(n => known.ContainsKey(n.Name)).DistinctBy(n => n.Name).ToArray();
        var nodeNames = nodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var children = nodes.Where(n => n.Parent != null && nodeNames.Contains(n.Parent)).ToLookup(n => n.Parent!, StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ordered = new List<BranchRow>();
        foreach (var n in nodes.Where(n => n.Parent == null || !nodeNames.Contains(n.Parent)).Concat(nodes)) Add(n, 0);
        void Add(BranchNode n, int depth)
        {
            if (!seen.Add(n.Name)) return;
            ordered.Add(new(known[n.Name], depth, n.Parent is { } p && nodeNames.Contains(p) ? p : null,
                n.Parent is { } parent && nodeNames.Contains(parent) ? Display(n.Tag, 40) : null, n.Kind));
            foreach (var child in children[n.Name]) Add(child, depth + 1);
        }
        var last = (checkpoints.SelectedItem as SavedCheckpoint)?.Tag;
        var branch = (branches.SelectedItem as BranchRow)?.Key;
        SetItems(checkpoints, saved.Items.Select(s => new SavedCheckpoint(s.Tag, s.Kind, Display(s.CreatedAt, 40))).ToArray());
        SetItems(branches, ordered.ToArray());
        checkpoints.SelectedItem = ((IEnumerable<SavedCheckpoint>)checkpoints.ItemsSource!).FirstOrDefault(c => c.Tag == last);
        branches.SelectedItem = ((IEnumerable<BranchRow>)branches.ItemsSource!).FirstOrDefault(n => n.Key == branch);
        if (snapshotInfoBar != null) Fluent2Controls.SetInfoBarTone(snapshotInfoBar, key == null ? BadgeTone.Info : BadgeTone.Success);
        snapshotState.Text = $"{(key == null ? UiStrings.T("snap.select_for_list") : PageCount(saved.Items.Length, ChrixUiPreferences.IsChinese ? "个检查点" : "checkpoint(s)", saved.More))} {PageCount(ordered.Count, ChrixUiPreferences.IsChinese ? "个可见分支节点" : "visible branch node(s)", tree.More)}";
        UpdateControls();
    }

    void ResetSnapshots()
    {
        checkpoints.ItemsSource = branches.ItemsSource = null;
        dropConfirm.IsChecked = snapshotLive.IsChecked = false;
        checkpointTag.Text = forkTarget.Text = "";
        snapshotState.Text = UiStrings.T("snap.waiting");
        if (snapshotInfoBar != null) Fluent2Controls.SetInfoBarTone(snapshotInfoBar, BadgeTone.Info);
        UpdateSnapshotsAvailability();
    }

    void SnapshotsFailed(string message)
    {
        snapshotState.Text = message;
        if (snapshotInfoBar != null) Fluent2Controls.SetInfoBarTone(snapshotInfoBar, BadgeTone.Danger);
        checkpoints.ItemsSource = branches.ItemsSource = null;
        UpdateSnapshotsAvailability();
    }

    void UpdateSnapshotsAvailability()
    {
        snapshotLive.IsEnabled = Editing && (snapshotLive.IsChecked == true || Has(MachineCapabilities.LiveFork) && Selected?.Live == true);
        int ckptCount = checkpoints.ItemCount;
        int branchCount = branches.ItemCount;
        if (snapCkptCountText != null) snapCkptCountText.Text = ckptCount.ToString();
        if (snapEmptyCkpts != null) snapEmptyCkpts.IsVisible = ckptCount == 0;
        if (snapEmptyBranches != null) snapEmptyBranches.IsVisible = branchCount == 0;
        if (snapSelectedValue != null)
        {
            if (checkpoints.SelectedItem is SavedCheckpoint saved)
            {
                string kindText = saved.Kind == SnapshotKind.Live ? UiStrings.T("snap.kind.live") : UiStrings.T("snap.kind.cold");
                snapSelectedValue.Text = $"{Display(saved.Tag, 48)}  ·  {kindText}  ·  {saved.CreatedAt}";
            }
            else
            {
                snapSelectedValue.Text = UiStrings.T("common.none");
            }
        }
    }

    void UpdateSnapshotsLocale()
    {
        if (snapPageTitle != null) snapPageTitle.Text = UiStrings.T("snap.title");
        if (snapPageSubtitle != null) snapPageSubtitle.Text = UiStrings.T("snap.subtitle");
        if (snapCkptCardTitle != null) snapCkptCardTitle.Text = ChrixUiPreferences.IsChinese ? "检查点列表" : "Checkpoints";
        if (snapCkptHint != null) snapCkptHint.Text = UiStrings.T("snap.hint");
        if (snapBranchCardTitle != null) snapBranchCardTitle.Text = UiStrings.T("snap.branch_title");
        if (snapBranchHint != null) snapBranchHint.Text = UiStrings.T("snap.branch_hint");
        if (snapSelectedTitle != null) snapSelectedTitle.Text = ChrixUiPreferences.IsChinese ? "当前选中检查点" : "Selected checkpoint";
        if (snapTreeCardTitle != null) snapTreeCardTitle.Text = UiStrings.T("snap.tree_title");
        if (snapEmptyCkpts != null) snapEmptyCkpts.Text = UiStrings.T("snap.empty_checkpoints");
        if (snapEmptyBranches != null) snapEmptyBranches.Text = UiStrings.T("snap.empty_branches");

        checkpointTag.PlaceholderText = UiStrings.T("snap.tag_placeholder");
        forkTarget.PlaceholderText = UiStrings.T("snap.branch_placeholder");
        snapshotLive.Content = UiStrings.T("snap.live_capture");
        dropConfirm.Content = UiStrings.T("snap.confirm_drop");

        if (btnCheckpointText != null) btnCheckpointText.Text = UiStrings.T("snap.create");
        if (btnDropText != null) btnDropText.Text = UiStrings.T("snap.drop");
        if (btnForkText != null) btnForkText.Text = UiStrings.T("snap.fork");
        if (btnRestoreText != null) btnRestoreText.Text = UiStrings.T("snap.restore");
        if (btnSwitchBranchText != null) btnSwitchBranchText.Text = UiStrings.T("snap.select_branch");

        // Rebuild templates so Cold/Live chip labels follow the active language
        checkpoints.ItemTemplate = BuildCheckpointTemplate();
        branches.ItemTemplate = BuildBranchTemplate();
        UpdateSnapshotsAvailability();
    }

    static TextBlock CardHeading()
    {
        var tb = new TextBlock { FontSize = 14.5, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        tb.Bind(TextBlock.ForegroundProperty, tb.GetResourceObservable("F2TextPrimaryBrush"));
        return tb;
    }

    static TextBlock MutedText(double size)
    {
        var tb = new TextBlock { FontSize = size, TextWrapping = TextWrapping.Wrap };
        tb.Bind(TextBlock.ForegroundProperty, tb.GetResourceObservable("F2TextSecondaryBrush"));
        return tb;
    }
}

file static class ControlFluentExtensions
{
    public static T Also<T>(this T value, Action<T> configure)
    {
        configure(value);
        return value;
    }
}
