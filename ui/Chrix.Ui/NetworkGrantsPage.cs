// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    static readonly string[] ShareModes = ["ro", "rw"];
    static readonly string[] PortProtocols = ["tcp", "udp"];
    static readonly string[] PermissionKinds = ["hostCommands", "egress", "sharedMemory", "compute"];

    readonly TextBlock grantsState = Text("", "GrantsState");

    // 1. 9P Host Shares
    readonly ListBox sharesList = List("SharesList");
    readonly TextBox shareHostBox = Field("ShareHostPath", "", 1024);
    readonly TextBox shareGuestBox = Field("ShareGuestPath", "/mnt/work", 512);
    readonly ComboBox shareModeBox = new() { Name = "ShareMode", ItemsSource = ShareModes, SelectedIndex = 0, MinWidth = 76 };
    readonly TextBlock sharesStatusText = Text("", "SharesStatus");

    // 2. Published Ports
    readonly ListBox portsList = List("PortsList");
    readonly TextBox portHostIpBox = Field("PortHostIp", "127.0.0.1", 64, "127.0.0.1");
    readonly TextBox portHostPortBox = Field("PortHostPort", "", 6);
    readonly TextBox portGuestPortBox = Field("PortGuestPort", "", 6);
    readonly ComboBox portProtoBox = new() { Name = "PortProtocol", ItemsSource = PortProtocols, SelectedIndex = 0, MinWidth = 76 };
    readonly TextBlock portsStatusText = Text("", "PortsStatus");

    // 3. Bound Host Permission References
    readonly ListBox permissionsList = List("PermissionsList");
    readonly ComboBox permKindBox = new() { Name = "PermissionKind", ItemsSource = PermissionKinds, SelectedIndex = 0, MinWidth = 140 };
    readonly TextBox permRefBox = Field("PermissionRef", "", 256);
    readonly TextBlock permsStatusText = Text("", "PermissionsStatus");
    PermissionReference[] loadedPermissions = [];
    bool permissionsLoaded;

    // 4. Shared-Memory Regions (SHM)
    readonly ListBox shmList = List("ShmList");
    readonly TextBox shmNameBox = Field("ShmRegionName", "", 64);
    readonly TextBox shmSizeBox = Field("ShmSizeBytes", "65536", 12, "65536");
    readonly CheckBox shmWritableBox = new() { Name = "ShmWritable" };
    readonly TextBlock shmStatusText = Text("", "ShmStatus");

    // 5. Approved Host-Command Aliases (read-only)
    readonly WrapPanel hostCommandsPanel = new() { Name = "HostCommandAliases", ItemSpacing = 8, LineSpacing = 8 };
    readonly TextBlock hostCmdStatusText = Text("", "HostCommandsStatus");

    // Localized chrome handles
    Border? grantsInfoBar;
    TextBlock? grantsPageTitle, grantsPageSubtitle,
        sharesTitle, portsTitle, permsTitle, shmTitle, hostCmdTitle,
        btnShareBrowseText, btnShareAddText, btnShareRemoveText,
        btnPortAddText, btnPortRemoveText,
        btnPermBindText, btnPermRevokeText,
        btnShmCreateText, btnShmCloseText;

    Control BuildGrants()
    {
        ConfigureCompactList(sharesList, BuildShareTemplate());
        ConfigureCompactList(portsList, BuildPortTemplate());
        ConfigureCompactList(permissionsList, BuildPermissionTemplate());
        ConfigureCompactList(shmList, BuildShmTemplate());

        sharesList.SelectionChanged += (_, _) => UpdateControls();
        portsList.SelectionChanged += (_, _) => UpdateControls();
        permissionsList.SelectionChanged += (_, _) => UpdateControls();
        shmList.SelectionChanged += (_, _) => UpdateControls();

        // Header
        grantsPageTitle = new TextBlock { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
        grantsPageTitle.Bind(TextBlock.ForegroundProperty, grantsPageTitle.GetResourceObservable("F2TextPrimaryBrush"));
        grantsPageSubtitle = new TextBlock { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
        grantsPageSubtitle.Bind(TextBlock.ForegroundProperty, grantsPageSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        var iconBadge = new Border
        {
            Width = 38,
            Height = 38,
            CornerRadius = Fluent2Tokens.RadiusCard,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Shield, 20),
            VerticalAlignment = VerticalAlignment.Center
        };
        iconBadge.Bind(Border.BackgroundProperty, iconBadge.GetResourceObservable("F2AccentSubtleBrush"));
        var header = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Children = { iconBadge, new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { grantsPageTitle, grantsPageSubtitle } } }
        };

        grantsInfoBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, grantsState, BadgeTone.Info);

        // Card 1: 9P Host Shares
        sharesTitle = CardHeading();
        var (btnShareBrowse, sbLabel) = MakeGrantsButton("ShareBrowse", Fluent2Icons.Folder, BrowseShareHostFolder,
            () => Editing && Has(MachineCapabilities.HostShares) && Selected != null, GrantsBtnKind.Subtle);
        btnShareBrowseText = sbLabel;
        var (btnShareAdd, saLabel) = MakeGrantsButton("ShareAdd", Fluent2Icons.Plus, AddHostShare,
            () => Editing && Has(MachineCapabilities.HostShares) && Selected != null, GrantsBtnKind.Primary);
        btnShareAddText = saLabel;
        var (btnShareRemove, srLabel) = MakeGrantsButton("ShareRemove", Fluent2Icons.Trash, RemoveSelectedShare,
            () => Editing && Has(MachineCapabilities.HostShares) && Selected != null && sharesList.SelectedItem is Share, GrantsBtnKind.Danger);
        btnShareRemoveText = srLabel;

        shareHostBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        shareGuestBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        var shareHostRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        shareHostRow.Children.Add(shareHostBox);
        Grid.SetColumn(btnShareBrowse, 1); shareHostRow.Children.Add(btnShareBrowse);

        var sharesCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                CardHeaderWithIcon(Fluent2Icons.Share, sharesTitle, sharesStatusText),
                sharesList,
                Fluent2Controls.Separator(),
                shareHostRow,
                new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8, Children = { shareGuestBox, shareModeBox.WithCol(1) } },
                Row(btnShareAdd, btnShareRemove)
            }
        });

        // Card 2: Published Ports
        portsTitle = CardHeading();
        var (btnPortAdd, paLabel) = MakeGrantsButton("PortPublish", Fluent2Icons.Plus, PublishPort,
            () => Editing && Has(MachineCapabilities.PortForward) && Selected != null, GrantsBtnKind.Primary);
        btnPortAddText = paLabel;
        var (btnPortRemove, prLabel) = MakeGrantsButton("PortUnpublish", Fluent2Icons.Trash, UnpublishSelectedPort,
            () => Editing && Has(MachineCapabilities.PortForward) && Selected != null && portsList.SelectedItem is PublishedPort, GrantsBtnKind.Danger);
        btnPortRemoveText = prLabel;

        var portForm = new Grid { ColumnDefinitions = new ColumnDefinitions("*,92,92,Auto"), ColumnSpacing = 8 };
        portHostIpBox.MinWidth = 0;
        portHostPortBox.MinWidth = 0;
        portGuestPortBox.MinWidth = 0;
        portForm.Children.Add(portHostIpBox);
        portForm.Children.Add(portHostPortBox.WithCol(1));
        portForm.Children.Add(portGuestPortBox.WithCol(2));
        portForm.Children.Add(portProtoBox.WithCol(3));

        var portsCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                CardHeaderWithIcon(Fluent2Icons.Network, portsTitle, portsStatusText),
                portsList,
                Fluent2Controls.Separator(),
                portForm,
                Row(btnPortAdd, btnPortRemove)
            }
        });

        var row1 = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 14 };
        row1.Children.Add(sharesCard);
        row1.Children.Add(portsCard.WithCol(1));

        // Card 3: Bound Host Permission References
        permsTitle = CardHeading();
        var (btnPermBind, pbLabel) = MakeGrantsButton("PermissionBind", Fluent2Icons.Plus, BindPermissionRef,
            () => Editing && permissionsLoaded && Has(MachineCapabilities.HostPermissions) && Selected != null, GrantsBtnKind.Primary);
        btnPermBindText = pbLabel;
        var (btnPermRevoke, pvLabel) = MakeGrantsButton("PermissionRevoke", Fluent2Icons.Trash, RevokeSelectedPermissionRef,
            () => Editing && permissionsLoaded && Has(MachineCapabilities.HostPermissions) && Selected != null &&
                permissionsList.SelectedItem is PermissionReference, GrantsBtnKind.Danger);
        btnPermRevokeText = pvLabel;

        permRefBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        var permForm = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 8 };
        permForm.Children.Add(permKindBox);
        permForm.Children.Add(permRefBox.WithCol(1));

        var permsCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                CardHeaderWithIcon(Fluent2Icons.Shield, permsTitle, permsStatusText),
                permissionsList,
                Fluent2Controls.Separator(),
                permForm,
                Row(btnPermBind, btnPermRevoke)
            }
        });

        // Card 4: Shared-Memory Regions (SHM)
        shmTitle = CardHeading();
        var (btnShmCreate, scLabel) = MakeGrantsButton("ShmCreate", Fluent2Icons.Plus, CreateShmRegion,
            () => Editing && Has(MachineCapabilities.Shm) && Selected != null, GrantsBtnKind.Primary);
        btnShmCreateText = scLabel;
        var (btnShmClose, sxLabel) = MakeGrantsButton("ShmClose", Fluent2Icons.Stop, CloseSelectedShmRegion,
            () => Editing && Has(MachineCapabilities.Shm) && Selected != null && shmList.SelectedItem is ShmRegion, GrantsBtnKind.Danger);
        btnShmCloseText = sxLabel;

        var shmForm = new Grid { ColumnDefinitions = new ColumnDefinitions("*,110,Auto"), ColumnSpacing = 8 };
        shmForm.Children.Add(shmNameBox);
        shmForm.Children.Add(shmSizeBox.WithCol(1));
        shmForm.Children.Add(shmWritableBox.WithCol(2));

        var shmCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                CardHeaderWithIcon(Fluent2Icons.Memory, shmTitle, shmStatusText),
                shmList,
                Fluent2Controls.Separator(),
                shmForm,
                Row(btnShmCreate, btnShmClose)
            }
        });

        var row2 = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 14 };
        row2.Children.Add(permsCard);
        row2.Children.Add(shmCard.WithCol(1));

        // Card 5: Approved Host-Command Aliases (read-only)
        hostCmdTitle = CardHeading();
        var cmdCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                CardHeaderWithIcon(Fluent2Icons.Terminal, hostCmdTitle, hostCmdStatusText),
                hostCommandsPanel
            }
        });

        UpdateGrantsLocale();
        grantsState.Text = UiStrings.T("common.select_prompt");
        return Scroll(new StackPanel { Spacing = 14, Children = { grantsInfoBar, row1, row2, cmdCard } });
    }

    static void ConfigureCompactList(ListBox list, IDataTemplate template)
    {
        list.MinHeight = 96;
        list.MaxHeight = 200;
        list.Background = Brushes.Transparent;
        list.BorderThickness = new Thickness(0);
        list.ItemTemplate = template;
    }

    static Grid CardHeaderWithIcon(string iconPath, TextBlock title, TextBlock statusText)
    {
        statusText.FontSize = 11.5;
        statusText.HorizontalAlignment = HorizontalAlignment.Right;
        statusText.VerticalAlignment = VerticalAlignment.Center;
        statusText.Bind(TextBlock.ForegroundProperty, statusText.GetResourceObservable("F2TextTertiaryBrush"));
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        grid.Children.Add(Fluent2Icons.Icon(iconPath, 16, "F2AccentBrush"));
        grid.Children.Add(title.WithCol(1));
        grid.Children.Add(statusText.WithCol(2));
        return grid;
    }

    enum GrantsBtnKind { Primary, Subtle, Danger }

    (Button Button, TextBlock Label) MakeGrantsButton(string name, string iconPath, Action invoke, Func<bool> enabled, GrantsBtnKind kind)
    {
        var btn = Command(name, name, invoke, enabled);
        switch (kind)
        {
            case GrantsBtnKind.Primary: Fluent2Controls.StylePrimaryButton(btn); break;
            case GrantsBtnKind.Danger: Fluent2Controls.StyleDangerButton(btn); break;
            default: Fluent2Controls.StyleSubtleButton(btn); break;
        }
        var iconKey = kind switch
        {
            GrantsBtnKind.Primary => "F2AccentTextBrush",
            GrantsBtnKind.Danger => "F2DangerBrush",
            _ => "F2TextPrimaryBrush"
        };
        var icon = Fluent2Icons.Icon(iconPath, 14, iconKey);
        var label = new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center };
        btn.Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, Children = { icon, label } };
        return (btn, label);
    }

    IDataTemplate BuildShareTemplate() => new FuncDataTemplate<Share>((s, _) =>
    {
        if (s == null) return new Panel();
        var pathText = new TextBlock
        {
            Text = $"{Display(s.HostPath, 60)}  →  {Display(s.Path, 48)}",
            FontSize = 12.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        pathText.Bind(TextBlock.ForegroundProperty, pathText.GetResourceObservable("F2TextPrimaryBrush"));
        var idText = new TextBlock { Text = Display(s.ShareId, 36), FontSize = 11 };
        idText.Bind(TextBlock.ForegroundProperty, idText.GetResourceObservable("F2TextTertiaryBrush"));
        var chip = Fluent2Controls.Chip(s.Mode == ShareMode.Rw ? "RW" : "RO",
            s.Mode == ShareMode.Rw ? BadgeTone.Warning : BadgeTone.Info);
        chip.VerticalAlignment = VerticalAlignment.Center;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        g.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Folder, 14, "F2TextSecondaryBrush"));
        g.Children.Add(new StackPanel { Spacing = 2, Children = { pathText, idText } }.WithCol(1));
        g.Children.Add(chip.WithCol(2));
        return new Border { Padding = new Thickness(4, 4), Child = g };
    });

    IDataTemplate BuildPortTemplate() => new FuncDataTemplate<PublishedPort>((p, _) =>
    {
        if (p == null) return new Panel();
        var mapText = new TextBlock
        {
            Text = $"{Display(p.HostIp, 40)}:{p.HostPort}  →  :{p.GuestPort}",
            FontSize = 12.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        mapText.Bind(TextBlock.ForegroundProperty, mapText.GetResourceObservable("F2TextPrimaryBrush"));
        var idText = new TextBlock { Text = Display(p.PortId, 36), FontSize = 11 };
        idText.Bind(TextBlock.ForegroundProperty, idText.GetResourceObservable("F2TextTertiaryBrush"));
        var chip = Fluent2Controls.Chip(p.Protocol == PortProtocol.Udp ? "UDP" : "TCP", BadgeTone.Accent);
        chip.VerticalAlignment = VerticalAlignment.Center;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        g.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Network, 14, "F2TextSecondaryBrush"));
        g.Children.Add(new StackPanel { Spacing = 2, Children = { mapText, idText } }.WithCol(1));
        g.Children.Add(chip.WithCol(2));
        return new Border { Padding = new Thickness(4, 4), Child = g };
    });

    IDataTemplate BuildPermissionTemplate() => new FuncDataTemplate<PermissionReference>((p, _) =>
    {
        if (p == null) return new Panel();
        var refText = new TextBlock
        {
            Text = Display(p.GrantRef, 80),
            FontSize = 12.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center
        };
        refText.Bind(TextBlock.ForegroundProperty, refText.GetResourceObservable("F2TextPrimaryBrush"));
        var chip = Fluent2Controls.Chip(p.Kind.ToString(), BadgeTone.Success);
        chip.VerticalAlignment = VerticalAlignment.Center;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        g.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Shield, 14, "F2SuccessBrush"));
        g.Children.Add(refText.WithCol(1));
        g.Children.Add(chip.WithCol(2));
        return new Border { Padding = new Thickness(4, 4), Child = g };
    });

    IDataTemplate BuildShmTemplate() => new FuncDataTemplate<ShmRegion>((r, _) =>
    {
        if (r == null) return new Panel();
        var nameText = new TextBlock
        {
            Text = Display(r.Region, 48),
            FontSize = 12.5,
            FontWeight = FontWeight.Medium,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        nameText.Bind(TextBlock.ForegroundProperty, nameText.GetResourceObservable("F2TextPrimaryBrush"));
        var metaText = new TextBlock
        {
            Text = $"{FormatFileSize(r.SizeBytes)} ({r.SizeBytes} B)  ·  gen {r.Generation}",
            FontSize = 11,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono)
        };
        metaText.Bind(TextBlock.ForegroundProperty, metaText.GetResourceObservable("F2TextTertiaryBrush"));
        var chip = Fluent2Controls.Chip(r.Writable ? "RW" : "RO", r.Writable ? BadgeTone.Warning : BadgeTone.Info);
        chip.VerticalAlignment = VerticalAlignment.Center;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        g.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Memory, 14, "F2TextSecondaryBrush"));
        g.Children.Add(new StackPanel { Spacing = 2, Children = { nameText, metaText } }.WithCol(1));
        g.Children.Add(chip.WithCol(2));
        return new Border { Padding = new Thickness(4, 4), Child = g };
    });

    // ---- 1. 9P Host Shares actions ----

    void BrowseShareHostFolder()
    {
        _ = PickHostFolder();
        async Task PickHostFolder()
        {
            var top = TopLevel.GetTopLevel(this);
            if (top?.StorageProvider is not { CanPickFolder: true } storage)
            {
                feedback.Text = UiStrings.T("err.platform");
                return;
            }
            try
            {
                var folders = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
                {
                    Title = UiStrings.T("grants.shares.host"),
                    AllowMultiple = false
                });
                if (folders.Count > 0 && folders[0].TryGetLocalPath() is { Length: > 0 } localPath)
                    shareHostBox.Text = localPath;
            }
            catch (Exception e) when (Recoverable(e))
            {
                feedback.Text = Explain(e);
            }
        }
    }

    void AddHostShare()
    {
        if (Selected is not { } machine) return;
        var hostPath = shareHostBox.Text?.Trim();
        var guestPath = shareGuestBox.Text?.Trim();
        if (string.IsNullOrEmpty(hostPath) || string.IsNullOrEmpty(guestPath) || !guestPath.StartsWith('/'))
        {
            feedback.Text = UiStrings.T("err.invalid_input");
            return;
        }
        var mode = Equals(shareModeBox.SelectedItem, "rw") ? ShareMode.Rw : ShareMode.Ro;
        var k = machine.Key;
        var req = new ShareAddParams { Name = k.Name, ExpectedId = k.InstanceId, HostPath = hostPath, Path = guestPath, Mode = mode };
        Operate(UiStrings.T("grants.shares.added"), async (client, rev, token) =>
            _ = await Mutate(client, ShareAdd, req, k, rev, token));
    }

    void RemoveSelectedShare()
    {
        if (Selected is not { } machine || sharesList.SelectedItem is not Share share) return;
        var k = machine.Key;
        var req = new ShareRemoveParams { Name = k.Name, ExpectedId = k.InstanceId, ShareId = share.ShareId };
        Operate(UiStrings.T("grants.shares.removed"), async (client, rev, token) =>
            _ = await Mutate(client, ShareRemove, req, k, rev, token));
    }

    // ---- 2. Published Ports actions ----

    void PublishPort()
    {
        if (Selected is not { } machine) return;
        var hostIp = string.IsNullOrWhiteSpace(portHostIpBox.Text) ? null : portHostIpBox.Text.Trim();
        if (!TryParsePort(portHostPortBox.Text, out int hostPort) || !TryParsePort(portGuestPortBox.Text, out int guestPort))
        {
            feedback.Text = UiStrings.T("err.invalid_input");
            return;
        }
        var proto = Equals(portProtoBox.SelectedItem, "udp") ? PortProtocol.Udp : PortProtocol.Tcp;
        var k = machine.Key;
        var req = new PortPublishParams
        {
            Name = k.Name,
            ExpectedId = k.InstanceId,
            HostIp = hostIp,
            HostPort = hostPort,
            GuestPort = guestPort,
            Protocol = proto
        };
        Operate(UiStrings.T("grants.ports.added"), async (client, rev, token) =>
            _ = await Mutate(client, PortPublish, req, k, rev, token));
    }

    void UnpublishSelectedPort()
    {
        if (Selected is not { } machine || portsList.SelectedItem is not PublishedPort port) return;
        var k = machine.Key;
        var req = new PortUnpublishParams { Name = k.Name, ExpectedId = k.InstanceId, PortId = port.PortId };
        Operate(UiStrings.T("grants.ports.removed"), async (client, rev, token) =>
            _ = await Mutate(client, PortUnpublish, req, k, rev, token));
    }

    static bool TryParsePort(string? text, out int port)
    {
        port = 0;
        return int.TryParse(text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is >= 1 and <= 65535;
    }

    // ---- 3. Host Permission Reference actions ----

    void BindPermissionRef()
    {
        if (Selected is not { } machine || !permissionsLoaded) return;
        var grantRef = permRefBox.Text?.Trim();
        if (string.IsNullOrEmpty(grantRef)) { feedback.Text = UiStrings.T("err.invalid_input"); return; }
        var kind = ParsePermissionKind(permKindBox.SelectedItem as string);
        var next = loadedPermissions.Any(g => g.Kind == kind && g.GrantRef == grantRef)
            ? loadedPermissions
            : [.. loadedPermissions, new PermissionReference { Kind = kind, GrantRef = grantRef }];
        ApplyPermissionSet(machine.Key, next);
    }

    void RevokeSelectedPermissionRef()
    {
        if (Selected is not { } machine || !permissionsLoaded || permissionsList.SelectedItem is not PermissionReference selected) return;
        var next = loadedPermissions.Where(g => !(g.Kind == selected.Kind && g.GrantRef == selected.GrantRef)).ToArray();
        ApplyPermissionSet(machine.Key, next);
    }

    void ApplyPermissionSet(ChrixMachineIdentity k, PermissionReference[] next)
    {
        var req = new PermissionsConfigureParams { Name = k.Name, ExpectedId = k.InstanceId, Grants = next };
        Operate(UiStrings.T("grants.perms.updated"), async (client, rev, token) =>
        {
            var res = Decode<Permissions>(await Mutate(client, PermissionsConfigure, req, k, rev, token));
            if (rev == revision)
            {
                loadedPermissions = res.Grants.ToArray();
                SetItems(permissionsList, loadedPermissions);
                permRefBox.Text = "";
            }
        });
    }

    static PermissionReferenceKind ParsePermissionKind(string? text) => text switch
    {
        "egress" => PermissionReferenceKind.Egress,
        "sharedMemory" => PermissionReferenceKind.SharedMemory,
        "compute" => PermissionReferenceKind.Compute,
        _ => PermissionReferenceKind.HostCommands
    };

    // ---- 4. SHM Region actions ----

    void CreateShmRegion()
    {
        if (Selected is not { } machine) return;
        var region = shmNameBox.Text?.Trim();
        if (string.IsNullOrEmpty(region) || !int.TryParse(shmSizeBox.Text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int size) || size <= 0)
        {
            feedback.Text = UiStrings.T("err.invalid_input");
            return;
        }
        var k = machine.Key;
        var req = new ShmCreateParams
        {
            Name = k.Name,
            ExpectedId = k.InstanceId,
            Region = region,
            SizeBytes = size,
            Writable = shmWritableBox.IsChecked == true
        };
        Operate(UiStrings.T("grants.shm.created"), async (client, rev, token) =>
            _ = await Mutate(client, ShmCreate, req, k, rev, token));
    }

    void CloseSelectedShmRegion()
    {
        if (Selected is not { } machine || shmList.SelectedItem is not ShmRegion region) return;
        var k = machine.Key;
        var req = new ShmCloseParams { Name = k.Name, ExpectedId = k.InstanceId, Region = region.Region };
        Operate(UiStrings.T("grants.shm.closed"), async (client, rev, token) =>
            _ = await Mutate(client, ShmClose, req, k, rev, token));
    }

    // ---- Loader & Lifecycle Hooks ----

    async Task LoadGrants(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        if (machine == null)
        {
            ResetGrants();
            return;
        }
        var key = machine.Key;

        // 1. Shares
        Share[] shares = [];
        string sharesMsg;
        if (!client.Supports(MachineCapabilities.HostShares)) sharesMsg = UiStrings.T("grants.shares.unavail");
        else
        {
            try
            {
                var paged = await ReadPages<Share>(client, MachineMethods.ShareList, cursor => new ShareListParams
                    { Name = key.Name, ExpectedId = key.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                    { var list = Decode<Chrix.Sdk.Generated.ShareList>(json); return (list.Shares, list.Cursor); }, token);
                shares = paged.Items;
                sharesMsg = PageCount(shares.Length, ChrixUiPreferences.IsChinese ? "个共享" : "share(s)", paged.More);
            }
            catch (ChrixRpcException e) { sharesMsg = Explain(e); }
        }

        // 2. Ports
        PublishedPort[] ports = [];
        string portsMsg;
        if (!client.Supports(MachineCapabilities.PortForward)) portsMsg = UiStrings.T("grants.ports.unavail");
        else
        {
            try
            {
                var paged = await ReadPages<PublishedPort>(client, MachineMethods.PortList, cursor => new PortListParams
                    { Name = key.Name, ExpectedId = key.InstanceId, Cursor = cursor, Limit = 64 }, json =>
                    { var list = Decode<Chrix.Sdk.Generated.PortList>(json); return (list.Ports, list.Cursor); }, token);
                ports = paged.Items;
                portsMsg = PageCount(ports.Length, ChrixUiPreferences.IsChinese ? "个端口" : "port(s)", paged.More);
            }
            catch (ChrixRpcException e) { portsMsg = Explain(e); }
        }

        // 3. Permissions
        PermissionReference[] perms = [];
        bool gotPerms = false;
        string permsMsg;
        if (!client.Supports(MachineCapabilities.HostPermissions)) permsMsg = UiStrings.T("grants.perms.unavail");
        else
        {
            try
            {
                var res = await Read<Permissions>(client, PermissionsGet,
                    new PermissionsGetParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                perms = res.Grants.ToArray();
                gotPerms = true;
                permsMsg = perms.Length.ToString(CultureInfo.InvariantCulture);
            }
            catch (ChrixRpcException e) { permsMsg = Explain(e); }
        }

        // 4. SHM Regions
        ShmRegion[] regions = [];
        string shmMsg;
        if (!client.Supports(MachineCapabilities.Shm)) shmMsg = UiStrings.T("grants.shm.unavail");
        else
        {
            try
            {
                var res = await Read<ShmRegionList>(client, MachineMethods.ShmList,
                    new ShmListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                regions = res.Regions.ToArray();
                shmMsg = regions.Length.ToString(CultureInfo.InvariantCulture);
            }
            catch (ChrixRpcException e) { shmMsg = Explain(e); }
        }

        // 5. Approved Host-Command Aliases (read-only)
        string[] commands = [];
        string cmdMsg;
        if (!client.Supports(MachineCapabilities.HostCommands)) cmdMsg = UiStrings.T("grants.cmd.unavail");
        else
        {
            try
            {
                var res = await Read<HostCommandList>(client, HostCommandsList,
                    new HostCommandsListParams { Name = key.Name, ExpectedId = key.InstanceId }, token);
                commands = res.Commands.ToArray();
                cmdMsg = commands.Length == 0 ? UiStrings.T("common.none") : commands.Length.ToString(CultureInfo.InvariantCulture);
            }
            catch (ChrixRpcException e) { cmdMsg = Explain(e); }
        }

        if (!IsCurrent(client, Page.Grants, rev, token)) return;

        if (grantsInfoBar != null) Fluent2Controls.SetInfoBarTone(grantsInfoBar, BadgeTone.Success);
        grantsState.Text = $"{Display(key.Name, 40)}  ·  {UiStrings.T("grants.title")}";

        var oldShareId = (sharesList.SelectedItem as Share)?.ShareId;
        SetItems(sharesList, shares);
        sharesList.SelectedItem = shares.FirstOrDefault(s => s.ShareId == oldShareId);
        sharesStatusText.Text = sharesMsg;

        var oldPortId = (portsList.SelectedItem as PublishedPort)?.PortId;
        SetItems(portsList, ports);
        portsList.SelectedItem = ports.FirstOrDefault(p => p.PortId == oldPortId);
        portsStatusText.Text = portsMsg;

        loadedPermissions = perms;
        permissionsLoaded = gotPerms;
        var oldPerm = permissionsList.SelectedItem as PermissionReference;
        SetItems(permissionsList, perms);
        if (oldPerm != null)
            permissionsList.SelectedItem = perms.FirstOrDefault(p => p.Kind == oldPerm.Kind && p.GrantRef == oldPerm.GrantRef);
        permsStatusText.Text = permsMsg;

        var oldRegion = (shmList.SelectedItem as ShmRegion)?.Region;
        SetItems(shmList, regions);
        shmList.SelectedItem = regions.FirstOrDefault(r => r.Region == oldRegion);
        shmStatusText.Text = shmMsg;

        hostCommandsPanel.Children.Clear();
        if (commands.Length == 0)
        {
            hostCommandsPanel.Children.Add(MutedText(12).AlsoText(cmdMsg));
        }
        else
        {
            foreach (var alias in commands)
                hostCommandsPanel.Children.Add(Fluent2Controls.Chip(Display(alias, 64), BadgeTone.Info));
        }
        hostCmdStatusText.Text = cmdMsg;

        UpdateControls();
    }

    void ResetGrants()
    {
        sharesList.ItemsSource = portsList.ItemsSource = permissionsList.ItemsSource = shmList.ItemsSource = null;
        loadedPermissions = [];
        permissionsLoaded = false;
        hostCommandsPanel.Children.Clear();
        sharesStatusText.Text = portsStatusText.Text = permsStatusText.Text = shmStatusText.Text = hostCmdStatusText.Text = "";
        grantsState.Text = UiStrings.T("common.select_prompt");
        if (grantsInfoBar != null) Fluent2Controls.SetInfoBarTone(grantsInfoBar, BadgeTone.Info);
        UpdateGrantsAvailability();
    }

    void GrantsFailed(string message)
    {
        grantsState.Text = message;
        if (grantsInfoBar != null) Fluent2Controls.SetInfoBarTone(grantsInfoBar, BadgeTone.Danger);
        sharesList.ItemsSource = portsList.ItemsSource = permissionsList.ItemsSource = shmList.ItemsSource = null;
        loadedPermissions = [];
        permissionsLoaded = false;
        hostCommandsPanel.Children.Clear();
        UpdateGrantsAvailability();
    }

    void UpdateGrantsAvailability()
    {
        bool hasSelected = Selected != null;
        bool canShare = Editing && hasSelected && Has(MachineCapabilities.HostShares);
        shareHostBox.IsEnabled = shareGuestBox.IsEnabled = shareModeBox.IsEnabled = canShare;

        bool canPort = Editing && hasSelected && Has(MachineCapabilities.PortForward);
        portHostIpBox.IsEnabled = portHostPortBox.IsEnabled = portGuestPortBox.IsEnabled = portProtoBox.IsEnabled = canPort;

        bool canPerm = Editing && hasSelected && Has(MachineCapabilities.HostPermissions) && permissionsLoaded;
        permKindBox.IsEnabled = permRefBox.IsEnabled = canPerm;

        bool canShm = Editing && hasSelected && Has(MachineCapabilities.Shm);
        shmNameBox.IsEnabled = shmSizeBox.IsEnabled = shmWritableBox.IsEnabled = canShm;
    }

    void UpdateGrantsLocale()
    {
        if (grantsPageTitle != null) grantsPageTitle.Text = UiStrings.T("grants.title");
        if (grantsPageSubtitle != null) grantsPageSubtitle.Text = UiStrings.T("grants.subtitle");
        if (Selected == null && string.Equals(grantsState.Text, "Select a machine", StringComparison.Ordinal))
            grantsState.Text = UiStrings.T("common.select_prompt");
        if (Selected == null && string.Equals(grantsState.Text, "请先选择一台机器", StringComparison.Ordinal))
            grantsState.Text = UiStrings.T("common.select_prompt");
        if (sharesTitle != null) sharesTitle.Text = UiStrings.T("grants.shares.title");
        if (portsTitle != null) portsTitle.Text = UiStrings.T("grants.ports.title");
        if (permsTitle != null) permsTitle.Text = UiStrings.T("grants.perms.title");
        if (shmTitle != null) shmTitle.Text = UiStrings.T("grants.shm.title");
        if (hostCmdTitle != null) hostCmdTitle.Text = UiStrings.T("grants.cmd.title");

        shareHostBox.PlaceholderText = UiStrings.T("grants.shares.host");
        shareGuestBox.PlaceholderText = UiStrings.T("grants.shares.guest");
        portHostIpBox.PlaceholderText = UiStrings.T("grants.ports.host_ip");
        portHostPortBox.PlaceholderText = UiStrings.T("grants.ports.host_port");
        portGuestPortBox.PlaceholderText = UiStrings.T("grants.ports.guest_port");
        permRefBox.PlaceholderText = UiStrings.T("grants.perms.ref");
        shmNameBox.PlaceholderText = UiStrings.T("grants.shm.name");
        shmSizeBox.PlaceholderText = UiStrings.T("grants.shm.size");
        shmWritableBox.Content = UiStrings.T("grants.shm.rw");

        if (btnShareBrowseText != null) btnShareBrowseText.Text = UiStrings.T("common.browse");
        if (btnShareAddText != null) btnShareAddText.Text = UiStrings.T("grants.shares.add");
        if (btnShareRemoveText != null) btnShareRemoveText.Text = UiStrings.T("grants.shares.remove");
        if (btnPortAddText != null) btnPortAddText.Text = UiStrings.T("grants.ports.add");
        if (btnPortRemoveText != null) btnPortRemoveText.Text = UiStrings.T("grants.ports.remove");
        if (btnPermBindText != null) btnPermBindText.Text = UiStrings.T("grants.perms.add");
        if (btnPermRevokeText != null) btnPermRevokeText.Text = UiStrings.T("grants.perms.remove");
        if (btnShmCreateText != null) btnShmCreateText.Text = UiStrings.T("grants.shm.create");
        if (btnShmCloseText != null) btnShmCloseText.Text = UiStrings.T("grants.shm.close");

        UpdateGrantsAvailability();
    }
}

file static class GrantsLayoutExtensions
{
    public static T WithCol<T>(this T control, int column) where T : Control
    {
        Grid.SetColumn(control, column);
        return control;
    }

    public static TextBlock AlsoText(this TextBlock tb, string text)
    {
        tb.Text = text;
        return tb;
    }
}
