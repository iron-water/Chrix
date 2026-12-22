// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    const long MaxTransferBytes = 64L * 1024 * 1024;
    static readonly string[] ProjectionBackends = ["auto", "projfs", "cloudfiles"];

    readonly TextBlock filesState = Text("", "FilesState");
    readonly TextBox guestPathBox = Field("GuestPath", "/", 1024, "/");
    readonly ListBox fileEntries = List("FileEntries");
    readonly TextBlock fileStatSummary = Text("", "FileStatSummary");
    readonly CheckBox filesOverwrite = new() { Name = "FilesOverwrite" };

    // Workspace projection controls (ProjFS / Cloud Files)
    readonly TextBox projGuestBox = Field("ProjGuestPath", "/workspace", 1024, "/workspace");
    readonly TextBox projHostBox = Field("ProjHostPath", "", 1024);
    readonly ComboBox projBackendBox = new() { Name = "ProjBackend", ItemsSource = ProjectionBackends, SelectedIndex = 0, MinWidth = 115 };
    readonly TextBlock projStateText = Text("", "ProjState");

    string currentGuestPath = "/";
    bool filesBusy;

    Border? filesInfoBar;
    TextBlock? filesPageTitle, filesPageSubtitle, filesDirTitle, filesCountText, filesEmptyText,
        filesProjTitle, filesProjBackendLabel, filesTransferLimitHint;
    TextBlock? btnFilesOpenText, btnFilesUpText, btnFilesRefreshText,
        btnFilesStatText, btnFilesDownloadText, btnFilesUploadText,
        btnProjMountText, btnProjUmountText;

    Control BuildFiles()
    {
        fileEntries.MinHeight = 190;
        fileEntries.MaxHeight = 360;
        fileEntries.Background = Brushes.Transparent;
        fileEntries.BorderThickness = new Thickness(0);
        fileEntries.ItemTemplate = BuildFileEntryTemplate();
        fileEntries.SelectionChanged += (_, _) =>
        {
            UpdateFilesSelectedSummary();
            UpdateControls();
        };
        fileEntries.DoubleTapped += (_, _) =>
        {
            if (fileEntries.SelectedItem is Chrix.Sdk.Generated.FileInfo { Kind: FileKind.Directory } dir)
                NavigateGuestDirectory(NormalizeGuestPath(dir.Path));
        };

        guestPathBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        guestPathBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && Ready && Has(MachineCapabilities.GuestFs) && Selected?.State == MachineState.Running)
            {
                NavigateGuestDirectory(guestPathBox.Text);
                e.Handled = true;
            }
        };

        // Page header
        filesPageTitle = new TextBlock { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
        filesPageTitle.Bind(TextBlock.ForegroundProperty, filesPageTitle.GetResourceObservable("F2TextPrimaryBrush"));
        filesPageSubtitle = new TextBlock { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
        filesPageSubtitle.Bind(TextBlock.ForegroundProperty, filesPageSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        var iconBadge = new Border
        {
            Width = 38,
            Height = 38,
            CornerRadius = Fluent2Tokens.RadiusCard,
            Child = Fluent2Icons.AccentIcon(Fluent2Icons.Folder, 20),
            VerticalAlignment = VerticalAlignment.Center
        };
        iconBadge.Bind(Border.BackgroundProperty, iconBadge.GetResourceObservable("F2AccentSubtleBrush"));
        var header = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Children = { iconBadge, new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center, Children = { filesPageTitle, filesPageSubtitle } } }
        };

        filesInfoBar = Fluent2Controls.InfoBar(Fluent2Icons.Info, filesState, BadgeTone.Info);

        // Path toolbar card
        var (btnOpen, openLabel) = MakeFilesButton("FilesOpen", Fluent2Icons.Folder, () => NavigateGuestDirectory(guestPathBox.Text), CanBrowseFiles, FilesBtnKind.Primary);
        btnFilesOpenText = openLabel;
        var (btnUp, upLabel) = MakeFilesButton("FilesUp", Fluent2Icons.Upload, () => NavigateGuestDirectory(ParentGuestPath(currentGuestPath)),
            () => CanBrowseFiles() && currentGuestPath != "/", FilesBtnKind.Subtle);
        btnFilesUpText = upLabel;
        var (btnRefresh, refreshLabel) = MakeFilesButton("FilesRefresh", Fluent2Icons.Refresh, () => Wake(), CanBrowseFiles, FilesBtnKind.Subtle);
        btnFilesRefreshText = refreshLabel;

        var pathBar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto,Auto"), ColumnSpacing = 8 };
        pathBar.Children.Add(guestPathBox);
        Grid.SetColumn(btnOpen, 1); pathBar.Children.Add(btnOpen);
        Grid.SetColumn(btnUp, 2); pathBar.Children.Add(btnUp);
        Grid.SetColumn(btnRefresh, 3); pathBar.Children.Add(btnRefresh);

        // Listing card
        filesDirTitle = CardHeading();
        filesCountText = new TextBlock { FontSize = 11.5, FontWeight = FontWeight.Medium, VerticalAlignment = VerticalAlignment.Center };
        filesCountText.Bind(TextBlock.ForegroundProperty, filesCountText.GetResourceObservable("F2TextSecondaryBrush"));
        var dirCountBadge = new Border { CornerRadius = Fluent2Tokens.RadiusPill, Padding = new Thickness(8, 2), Child = filesCountText };
        dirCountBadge.Bind(Border.BackgroundProperty, dirCountBadge.GetResourceObservable("F2NeutralBgBrush"));
        var dirHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 8 };
        dirHeader.Children.Add(Fluent2Icons.Icon(Fluent2Icons.Folder, 16, "F2AccentBrush"));
        Grid.SetColumn(filesDirTitle, 1); dirHeader.Children.Add(filesDirTitle);
        Grid.SetColumn(dirCountBadge, 2); dirHeader.Children.Add(dirCountBadge);

        filesEmptyText = MutedText(12);
        filesEmptyText.HorizontalAlignment = HorizontalAlignment.Center;
        filesEmptyText.Margin = new Thickness(0, 18);

        // Selected file detail + transfer bar
        fileStatSummary.FontSize = 12;
        fileStatSummary.FontFamily = new FontFamily(Fluent2Tokens.FontMono);
        fileStatSummary.Bind(TextBlock.ForegroundProperty, fileStatSummary.GetResourceObservable("F2TextPrimaryBrush"));
        var statCard = Fluent2Controls.Card(fileStatSummary, new Thickness(12, 9), alt: true);

        var (btnStat, statLabel) = MakeFilesButton("FilesStat", Fluent2Icons.Info, InspectSelectedEntry,
            () => CanBrowseFiles() && fileEntries.SelectedItem is Chrix.Sdk.Generated.FileInfo, FilesBtnKind.Subtle);
        btnFilesStatText = statLabel;
        var (btnDownload, dlLabel) = MakeFilesButton("FilesDownload", Fluent2Icons.Download, DownloadSelectedFile,
            () => Ready && !filesBusy && Has(MachineCapabilities.GuestFs) && Selected?.State == MachineState.Running &&
                fileEntries.SelectedItem is Chrix.Sdk.Generated.FileInfo { Kind: FileKind.File }, FilesBtnKind.Subtle);
        btnFilesDownloadText = dlLabel;
        var (btnUpload, ulLabel) = MakeFilesButton("FilesUpload", Fluent2Icons.Upload, UploadFileToCurrentDirectory,
            () => Editing && !filesBusy && Has(MachineCapabilities.GuestFs) && Selected?.State == MachineState.Running, FilesBtnKind.Primary);
        btnFilesUploadText = ulLabel;

        filesTransferLimitHint = MutedText(11.5);
        filesTransferLimitHint.VerticalAlignment = VerticalAlignment.Center;

        var transferRow = new WrapPanel
        {
            ItemSpacing = 10,
            LineSpacing = 8,
            Children = { btnStat, btnDownload, filesOverwrite, btnUpload, filesTransferLimitHint }
        };

        var listingCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 12,
            Children =
            {
                pathBar,
                Fluent2Controls.Separator(),
                dirHeader,
                new Grid { Children = { fileEntries, filesEmptyText } },
                Fluent2Controls.Separator(),
                statCard,
                transferRow
            }
        });

        // Workspace Projection card (ProjFS / Cloud Files)
        filesProjTitle = CardHeading();
        var projHeader = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { Fluent2Icons.Icon(Fluent2Icons.Share, 16, "F2AccentBrush"), filesProjTitle }
        };
        filesProjBackendLabel = MutedText(12);
        filesProjBackendLabel.VerticalAlignment = VerticalAlignment.Center;

        projGuestBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        projHostBox.HorizontalAlignment = HorizontalAlignment.Stretch;
        var projGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            ColumnSpacing = 10
        };
        projGrid.Children.Add(projGuestBox);
        Grid.SetColumn(projHostBox, 1);
        projGrid.Children.Add(projHostBox);

        var (btnMount, mountLabel) = MakeFilesButton("ProjMount", Fluent2Icons.Plug, MountProjection,
            () => Editing && Has(MachineCapabilities.WorkspaceProjection) && Selected?.State == MachineState.Running, FilesBtnKind.Primary);
        btnProjMountText = mountLabel;
        var (btnUmount, umountLabel) = MakeFilesButton("ProjUmount", Fluent2Icons.Stop, UnmountProjection,
            () => Editing && Has(MachineCapabilities.WorkspaceProjection) && Selected != null, FilesBtnKind.Danger);
        btnProjUmountText = umountLabel;

        projStateText.FontSize = 12;
        projStateText.Bind(TextBlock.ForegroundProperty, projStateText.GetResourceObservable("F2TextSecondaryBrush"));

        var projCard = Fluent2Controls.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                projHeader,
                projGrid,
                new WrapPanel
                {
                    ItemSpacing = 10,
                    LineSpacing = 8,
                    Children = { filesProjBackendLabel, projBackendBox, btnMount, btnUmount }
                },
                projStateText
            }
        });

        UpdateFilesLocale();
        filesState.Text = UiStrings.T("files.state_idle");
        UpdateFilesSelectedSummary();
        return Scroll(new StackPanel { Spacing = 14, Children = { filesInfoBar, listingCard, projCard } });
    }

    enum FilesBtnKind { Primary, Subtle, Danger }

    (Button Button, TextBlock Label) MakeFilesButton(string name, string iconPath, Action invoke, Func<bool> enabled, FilesBtnKind kind)
    {
        var btn = Command(name, name, invoke, enabled);
        switch (kind)
        {
            case FilesBtnKind.Primary: Fluent2Controls.StylePrimaryButton(btn); break;
            case FilesBtnKind.Danger: Fluent2Controls.StyleDangerButton(btn); break;
            default: Fluent2Controls.StyleSubtleButton(btn); break;
        }
        var iconKey = kind switch
        {
            FilesBtnKind.Primary => "F2AccentTextBrush",
            FilesBtnKind.Danger => "F2DangerBrush",
            _ => "F2TextPrimaryBrush"
        };
        var icon = Fluent2Icons.Icon(iconPath, 14, iconKey);
        var label = new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center };
        btn.Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, Children = { icon, label } };
        return (btn, label);
    }

    IDataTemplate BuildFileEntryTemplate() => new FuncDataTemplate<Chrix.Sdk.Generated.FileInfo>((item, _) =>
    {
        if (item == null) return new Panel();
        (string iconPath, string brushKey, BadgeTone tone, string kindText) = item.Kind switch
        {
            FileKind.Directory => (Fluent2Icons.Folder, "F2AccentBrush", BadgeTone.Accent, ChrixUiPreferences.IsChinese ? "目录" : "dir"),
            FileKind.Symlink => (Fluent2Icons.External, "F2WarningBrush", BadgeTone.Warning, ChrixUiPreferences.IsChinese ? "链接" : "link"),
            FileKind.File => (Fluent2Icons.File, "F2TextSecondaryBrush", BadgeTone.Neutral, ChrixUiPreferences.IsChinese ? "文件" : "file"),
            _ => (Fluent2Icons.Info, "F2TextTertiaryBrush", BadgeTone.Neutral, ChrixUiPreferences.IsChinese ? "其他" : "other")
        };
        var nameBlock = new TextBlock
        {
            Text = Display(EntryDisplayName(item.Path), 96),
            FontSize = 13,
            FontWeight = item.Kind == FileKind.Directory ? FontWeight.SemiBold : FontWeight.Normal,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center
        };
        nameBlock.Bind(TextBlock.ForegroundProperty, nameBlock.GetResourceObservable("F2TextPrimaryBrush"));

        var sizeBlock = new TextBlock
        {
            Text = item.Kind == FileKind.Directory ? "—" : FormatFileSize(item.SizeBytes),
            FontSize = 11.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            MinWidth = 76,
            TextAlignment = TextAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center
        };
        sizeBlock.Bind(TextBlock.ForegroundProperty, sizeBlock.GetResourceObservable("F2TextSecondaryBrush"));

        var timeBlock = new TextBlock
        {
            Text = Display(item.ModifiedAt, 32),
            FontSize = 11.5,
            FontFamily = new FontFamily(Fluent2Tokens.FontMono),
            MinWidth = 130,
            TextAlignment = TextAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center
        };
        timeBlock.Bind(TextBlock.ForegroundProperty, timeBlock.GetResourceObservable("F2TextTertiaryBrush"));

        var chip = Fluent2Controls.Chip(kindText, tone);
        chip.VerticalAlignment = VerticalAlignment.Center;

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto,Auto,Auto"), ColumnSpacing = 10 };
        grid.Children.Add(Fluent2Icons.Icon(iconPath, 15, brushKey));
        Grid.SetColumn(nameBlock, 1); grid.Children.Add(nameBlock);
        Grid.SetColumn(chip, 2); grid.Children.Add(chip);
        Grid.SetColumn(sizeBlock, 3); grid.Children.Add(sizeBlock);
        Grid.SetColumn(timeBlock, 4); grid.Children.Add(timeBlock);
        return new Border { Padding = new Thickness(6, 5), Child = grid };
    });

    bool CanBrowseFiles() => Ready && Has(MachineCapabilities.GuestFs) && Selected?.State == MachineState.Running;

    void NavigateGuestDirectory(string? raw)
    {
        var normalized = NormalizeGuestPath(raw);
        currentGuestPath = normalized;
        guestPathBox.Text = normalized;
        fileEntries.SelectedItem = null;
        UpdateFilesSelectedSummary();
        Wake();
    }

    async Task LoadFiles(MachineClient client, MachineRow? machine, int rev, CancellationToken token)
    {
        if (!Has(MachineCapabilities.GuestFs))
        {
            SetItems(fileEntries, Array.Empty<Chrix.Sdk.Generated.FileInfo>());
            filesState.Text = UiStrings.T("files.unavailable");
            if (filesInfoBar != null) Fluent2Controls.SetInfoBarTone(filesInfoBar, BadgeTone.Warning);
            UpdateFilesAvailability();
            return;
        }
        if (machine == null || machine.State != MachineState.Running)
        {
            SetItems(fileEntries, Array.Empty<Chrix.Sdk.Generated.FileInfo>());
            filesState.Text = UiStrings.T("files.state_idle");
            if (filesInfoBar != null) Fluent2Controls.SetInfoBarTone(filesInfoBar, BadgeTone.Info);
            UpdateFilesAvailability();
            return;
        }
        var key = machine.Key;
        var path = NormalizeGuestPath(currentGuestPath);
        var result = await ReadPages<Chrix.Sdk.Generated.FileInfo>(client, FsList, cursor => new FsListParams
            { Name = key.Name, ExpectedId = key.InstanceId, Path = path, Cursor = cursor, Limit = 64 }, json =>
            { var list = Decode<DirectoryListing>(json); return (list.Entries, list.Cursor); }, token);
        if (!IsCurrent(client, Page.Files, rev, token) || path != currentGuestPath) return;

        var ordered = result.Items
            .OrderBy(e => e.Kind switch { FileKind.Directory => 0, FileKind.Symlink => 1, FileKind.File => 2, _ => 3 })
            .ThenBy(e => EntryDisplayName(e.Path), StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var prevPath = (fileEntries.SelectedItem as Chrix.Sdk.Generated.FileInfo)?.Path;
        SetItems(fileEntries, ordered);
        if (prevPath != null)
            fileEntries.SelectedItem = ordered.FirstOrDefault(e => e.Path == prevPath);
        if (filesInfoBar != null) Fluent2Controls.SetInfoBarTone(filesInfoBar, BadgeTone.Success);
        filesState.Text = $"{Display(path, 100)}  ·  {PageCount(ordered.Length, ChrixUiPreferences.IsChinese ? "项" : "entry(ies)", result.More)}";
        UpdateFilesSelectedSummary();
        UpdateControls();
    }

    void InspectSelectedEntry()
    {
        if (Selected is not { } machine || fileEntries.SelectedItem is not Chrix.Sdk.Generated.FileInfo entry ||
            connection?.Client is not { } client) return;
        _ = RunStat();
        async Task RunStat()
        {
            int rev = revision;
            using var deadline = Deadline(context.Token, 10);
            try
            {
                var info = await Read<Chrix.Sdk.Generated.FileInfo>(client, FsStat,
                    new FsStatParams { Name = machine.Key.Name, ExpectedId = machine.Key.InstanceId, Path = entry.Path }, deadline.Token);
                if (rev != revision) return;
                fileStatSummary.Text = FormatStatSummary(info);
            }
            catch (Exception e) when (Recoverable(e))
            {
                if (rev == revision) feedback.Text = Explain(e);
            }
        }
    }

    void DownloadSelectedFile()
    {
        if (!Ready || filesBusy || connection?.Client is not { } client ||
            Selected is not { State: MachineState.Running } machine ||
            fileEntries.SelectedItem is not Chrix.Sdk.Generated.FileInfo { Kind: FileKind.File } entry)
        {
            feedback.Text = UiStrings.T("files.select_file");
            return;
        }
        _ = RunDownload(client, machine.Key, entry.Path, revision);
    }

    async Task RunDownload(MachineClient client, ChrixMachineIdentity key, string guestFilePath, int rev)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top?.StorageProvider is not { CanSave: true } storage)
        {
            feedback.Text = UiStrings.T("err.platform");
            return;
        }
        IStorageFile? targetFile;
        try
        {
            targetFile = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = UiStrings.T("files.download"),
                SuggestedFileName = SanitizeFileName(EntryDisplayName(guestFilePath))
            });
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (rev == revision) feedback.Text = Explain(e);
            return;
        }
        if (targetFile == null || disposed || rev != revision || Selected?.Key != key || connection?.Client != client) return;

        using var deadline = Deadline(context.Token, 120);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        busy = filesBusy = true;
        UpdateControls();
        feedback.Text = UiStrings.T("common.working");
        string? streamId = null;
        Stream? remote = null;
        try
        {
            (streamId, remote) = await client.OpenStreamAsync("download", deadline.Token);
            await using var local = await targetFile.OpenWriteAsync();
            var copyTask = CopyBoundedAsync(remote, local, MaxTransferBytes, linked.Token);
            var rpcTask = client.CallAsync(FsRead, new FsReadParams
            {
                Name = key.Name,
                ExpectedId = key.InstanceId,
                Path = guestFilePath,
                StreamId = streamId
            }, linked.Token);
            var (copied, rpcJson) = await AwaitPairedStreamAndRpc(copyTask, rpcTask, linked, remote);
            await local.FlushAsync(deadline.Token);
            var result = Decode<FileReadResult>(rpcJson);
            if (rev == revision)
                feedback.Text = UiStrings.F("files.downloaded", Math.Max(result.BytesRead, copied), Display(targetFile.Name, 80));
        }
        catch (Exception e) when (Recoverable(e))
        {
            linked.Cancel();
            if (remote == null && streamId != null) await BestEffortCloseStream(client, streamId);
            if (rev == revision)
                feedback.Text = Explain(e) + (e is OperationCanceledException or IOException or TimeoutException ? UiStrings.T("common.outcome_unknown") : "");
        }
        finally
        {
            if (remote != null) try { await remote.DisposeAsync(); } catch { }
            busy = filesBusy = false;
            UpdateControls();
        }
    }

    void UploadFileToCurrentDirectory()
    {
        if (!Editing || filesBusy || !Has(MachineCapabilities.GuestFs) || Selected is not { State: MachineState.Running } machine) return;
        _ = PickAndUpload(machine.Key, currentGuestPath, filesOverwrite.IsChecked == true, revision);
    }

    async Task PickAndUpload(ChrixMachineIdentity key, string targetDir, bool overwrite, int rev)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top?.StorageProvider is not { CanOpen: true } storage)
        {
            feedback.Text = UiStrings.T("err.platform");
            return;
        }
        IReadOnlyList<IStorageFile> picked;
        try
        {
            picked = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = UiStrings.T("files.upload"),
                AllowMultiple = false
            });
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (rev == revision) feedback.Text = Explain(e);
            return;
        }
        if (picked.Count == 0 || disposed || rev != revision || Selected?.Key != key || !Editing) return;

        var sourceFile = picked[0];
        var safeName = SanitizeFileName(sourceFile.Name);
        if (safeName is "" or "." or "..")
        {
            feedback.Text = UiStrings.T("err.invalid_input");
            return;
        }
        ulong? reportedSize = null;
        try { reportedSize = (await sourceFile.GetBasicPropertiesAsync()).Size; } catch { }
        if (reportedSize is > (ulong)MaxTransferBytes)
        {
            feedback.Text = ChrixUiPreferences.IsChinese ? "文件超过 64 MiB 传输上限。" : "File exceeds the 64 MiB transfer limit.";
            return;
        }
        string destPath = JoinGuestPath(targetDir, safeName);
        string sizeHint = reportedSize is { } s ? s.ToString(CultureInfo.InvariantCulture) : "…";
        long? expectedBytes = reportedSize is { } sz && sz <= long.MaxValue ? (long)sz : null;

        Operate(UiStrings.F("files.uploaded", sizeHint, Display(destPath, 80)), async (client, opRev, token) =>
        {
            filesBusy = true;
            UpdateControls();
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token);
            string? streamId = null;
            Stream? remote = null;
            bool rpcAttempted = false;
            try
            {
                await using var local = await sourceFile.OpenReadAsync();
                if (local.CanSeek && local.Length > MaxTransferBytes)
                    throw new InvalidOperationException("File exceeds 64 MiB limit.");
                if (expectedBytes == null && local.CanSeek) expectedBytes = local.Length;

                (streamId, remote) = await client.OpenStreamAsync("upload", token);
                var req = new FsWriteParams
                {
                    Name = key.Name,
                    ExpectedId = key.InstanceId,
                    Path = destPath,
                    StreamId = streamId,
                    Overwrite = overwrite ? true : null,
                    ExpectedBytes = expectedBytes
                };
                var copyTask = CopyAndCloseUploadAsync(local, remote, MaxTransferBytes, linked.Token);
                rpcAttempted = true;
                var rpcTask = Mutate(client, FsWrite, req, key, opRev, linked.Token);
                var (copied, rpcJson) = await AwaitPairedStreamAndRpc(copyTask, rpcTask, linked, remote);
                var result = Decode<FileWriteResult>(rpcJson);
                if (opRev == revision)
                {
                    fileStatSummary.Text = $"{Display(destPath, 96)}  ·  {FormatFileSize(result.BytesWritten)} ({result.BytesWritten} B)";
                    if (reportedSize == null)
                        feedback.Text = UiStrings.F("files.uploaded", Math.Max(result.BytesWritten, copied), Display(destPath, 80));
                }
            }
            catch (UnauthorizedAccessException)
            {
                linked.Cancel();
                if (remote != null) try { await remote.DisposeAsync(); } catch { }
                if (streamId != null) await BestEffortCloseStream(client, streamId);
                throw;
            }
            catch
            {
                linked.Cancel();
                if (remote != null) try { await remote.DisposeAsync(); } catch { }
                if (streamId != null && !rpcAttempted) await BestEffortCloseStream(client, streamId);
                throw;
            }
            finally
            {
                if (remote != null) try { await remote.DisposeAsync(); } catch { }
                filesBusy = false;
            }
        });
    }

    static async Task<(long Bytes, JsonElement RpcResult)> AwaitPairedStreamAndRpc(
        Task<long> copyTask, Task<JsonElement> rpcTask, CancellationTokenSource linked, Stream remote)
    {
        var first = await Task.WhenAny(copyTask, rpcTask);
        if (first.IsFaulted || first.IsCanceled)
        {
            linked.Cancel();
            try { await remote.DisposeAsync(); } catch { }
            if (ReferenceEquals(first, copyTask)) try { await rpcTask; } catch { }
            else try { await copyTask; } catch { }
            if (ReferenceEquals(first, copyTask)) await copyTask;
            await rpcTask;
        }
        try
        {
            if (ReferenceEquals(first, copyTask))
            {
                long copied = await copyTask;
                var json = await rpcTask;
                return (copied, json);
            }
            var result = await rpcTask;
            long bytes = await copyTask;
            return (bytes, result);
        }
        catch
        {
            linked.Cancel();
            try { await remote.DisposeAsync(); } catch { }
            throw;
        }
    }

    static async Task<long> CopyAndCloseUploadAsync(Stream source, Stream remote, long maxBytes, CancellationToken token)
    {
        try
        {
            long total = await CopyBoundedAsync(source, remote, maxBytes, token);
            await remote.FlushAsync(token);
            return total;
        }
        finally
        {
            // Disposing the upload pipe sends EOF so the daemon completes fs.write.
            try { await remote.DisposeAsync(); } catch { }
        }
    }

    static async Task<long> CopyBoundedAsync(Stream source, Stream destination, long maxBytes, CancellationToken token)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(65536);
        long total = 0;
        try
        {
            while (true)
            {
                int read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), token);
                if (read == 0) break;
                total += read;
                if (total > maxBytes)
                    throw new InvalidOperationException($"Transfer exceeds maximum limit of {maxBytes} bytes.");
                await destination.WriteAsync(buffer.AsMemory(0, read), token);
            }
            return total;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    static async Task BestEffortCloseStream(MachineClient client, string streamId)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await client.CallAsync(StreamClose, new StreamCloseParams { StreamId = streamId }, cts.Token);
        }
        catch (Exception ex) when (Recoverable(ex)) { }
    }

    void MountProjection()
    {
        if (Selected is not { State: MachineState.Running } machine) return;
        if (string.IsNullOrWhiteSpace(projGuestBox.Text))
        {
            feedback.Text = UiStrings.T("err.invalid_input");
            return;
        }
        var guestDir = NormalizeGuestPath(projGuestBox.Text);
        var hostDir = string.IsNullOrWhiteSpace(projHostBox.Text) ? null : projHostBox.Text.Trim();
        var backend = (projBackendBox.SelectedItem as string) switch
        {
            "projfs" => FsMountParamsBackend.Projfs,
            "cloudfiles" => FsMountParamsBackend.Cloudfiles,
            _ => FsMountParamsBackend.Auto
        };
        var k = machine.Key;
        var req = new FsMountParams { Name = k.Name, ExpectedId = k.InstanceId, Path = guestDir, HostPath = hostDir, Backend = backend };
        Operate(UiStrings.F("files.mounted", backend.ToString().ToLowerInvariant(), Display(guestDir, 60), Display(hostDir ?? "default", 80)), async (client, rev, token) =>
        {
            var res = Decode<WorkspaceProjection>(await Mutate(client, FsMount, req, k, rev, token));
            if (rev == revision)
                projStateText.Text = UiStrings.F("files.mounted", res.Backend.ToString().ToLowerInvariant(), Display(res.Path, 80), Display(res.HostPath, 100));
        });
    }

    void UnmountProjection()
    {
        if (Selected is not { } machine) return;
        var k = machine.Key;
        Operate(UiStrings.T("files.unmounted"), async (client, rev, token) =>
        {
            _ = await Mutate(client, FsUmount, new FsUmountParams { Name = k.Name, ExpectedId = k.InstanceId }, k, rev, token);
            if (rev == revision) projStateText.Text = UiStrings.T("files.unmounted");
        });
    }

    void ResetFiles()
    {
        currentGuestPath = "/";
        guestPathBox.Text = "/";
        projGuestBox.Text = "/workspace";
        projHostBox.Text = "";
        fileEntries.ItemsSource = null;
        filesState.Text = UiStrings.T("files.state_idle");
        projStateText.Text = Has(MachineCapabilities.WorkspaceProjection) ? "" : UiStrings.T("files.proj_unavailable");
        if (filesInfoBar != null) Fluent2Controls.SetInfoBarTone(filesInfoBar, BadgeTone.Info);
        UpdateFilesSelectedSummary();
        UpdateFilesAvailability();
    }

    void FilesFailed(string message)
    {
        filesState.Text = message;
        if (filesInfoBar != null) Fluent2Controls.SetInfoBarTone(filesInfoBar, BadgeTone.Danger);
        fileEntries.ItemsSource = null;
        UpdateFilesAvailability();
    }

    void UpdateFilesAvailability()
    {
        bool hasFs = Has(MachineCapabilities.GuestFs);
        bool hasProj = Has(MachineCapabilities.WorkspaceProjection);
        guestPathBox.IsEnabled = hasFs && Selected?.State == MachineState.Running;
        filesOverwrite.IsEnabled = Editing && hasFs && Selected?.State == MachineState.Running;
        projGuestBox.IsEnabled = projHostBox.IsEnabled = projBackendBox.IsEnabled = Editing && hasProj && Selected?.State == MachineState.Running;
        if (!hasProj && string.IsNullOrEmpty(projStateText.Text))
            projStateText.Text = UiStrings.T("files.proj_unavailable");
        else if (hasProj && projStateText.Text == UiStrings.T("files.proj_unavailable"))
            projStateText.Text = "";
        int count = fileEntries.ItemCount;
        if (filesCountText != null) filesCountText.Text = count.ToString();
        if (filesEmptyText != null) filesEmptyText.IsVisible = count == 0;
    }

    void UpdateFilesLocale()
    {
        if (filesPageTitle != null) filesPageTitle.Text = UiStrings.T("files.title");
        if (filesPageSubtitle != null) filesPageSubtitle.Text = UiStrings.T("files.subtitle");
        if (filesDirTitle != null) filesDirTitle.Text = UiStrings.T("files.path");
        if (filesEmptyText != null) filesEmptyText.Text = ChrixUiPreferences.IsChinese ? "目录为空或尚未加载" : "Directory is empty or not loaded";
        if (filesProjTitle != null) filesProjTitle.Text = UiStrings.T("files.proj_title");
        if (filesProjBackendLabel != null) filesProjBackendLabel.Text = ChrixUiPreferences.IsChinese ? "后端" : "Backend";
        if (filesTransferLimitHint != null) filesTransferLimitHint.Text = ChrixUiPreferences.IsChinese ? "单文件上限 64 MiB" : "64 MiB limit";

        guestPathBox.PlaceholderText = UiStrings.T("files.path");
        filesOverwrite.Content = UiStrings.T("files.overwrite");
        projGuestBox.PlaceholderText = UiStrings.T("files.proj_guest");
        projHostBox.PlaceholderText = UiStrings.T("files.proj_host");

        if (btnFilesOpenText != null) btnFilesOpenText.Text = UiStrings.T("files.list");
        if (btnFilesUpText != null) btnFilesUpText.Text = UiStrings.T("files.up");
        if (btnFilesRefreshText != null) btnFilesRefreshText.Text = UiStrings.T("common.refresh");
        if (btnFilesStatText != null) btnFilesStatText.Text = UiStrings.T("files.stat");
        if (btnFilesDownloadText != null) btnFilesDownloadText.Text = UiStrings.T("files.download");
        if (btnFilesUploadText != null) btnFilesUploadText.Text = UiStrings.T("files.upload");
        if (btnProjMountText != null) btnProjMountText.Text = UiStrings.T("files.proj_mount");
        if (btnProjUmountText != null) btnProjUmountText.Text = UiStrings.T("files.proj_umount");

        fileEntries.ItemTemplate = BuildFileEntryTemplate();
        UpdateFilesSelectedSummary();
        UpdateFilesAvailability();
    }

    void UpdateFilesSelectedSummary()
    {
        if (fileEntries.SelectedItem is Chrix.Sdk.Generated.FileInfo info)
            fileStatSummary.Text = FormatStatSummary(info);
        else
            fileStatSummary.Text = UiStrings.T("files.select_file");
    }

    static string FormatStatSummary(Chrix.Sdk.Generated.FileInfo info) =>
        $"{Display(info.Path, 110)}  ·  {info.Kind}  ·  {(info.SizeBytes is { } s ? $"{FormatFileSize(s)} ({s} B)" : "—")}  ·  {Display(info.ModifiedAt, 32)}";

    static string NormalizeGuestPath(string? raw)
    {
        var p = (raw ?? "/").Trim().Replace('\\', '/');
        p = new string(p.Where(c => !char.IsControl(c)).ToArray());
        if (p.Length == 0) return "/";
        if (!p.StartsWith('/')) p = "/" + p;
        while (p.Contains("//", StringComparison.Ordinal)) p = p.Replace("//", "/", StringComparison.Ordinal);
        return p.Length > 1 ? p.TrimEnd('/') : "/";
    }

    static string ParentGuestPath(string path)
    {
        var norm = NormalizeGuestPath(path);
        if (norm == "/") return "/";
        int idx = norm.LastIndexOf('/');
        return idx <= 0 ? "/" : norm[..idx];
    }

    static string JoinGuestPath(string dir, string name)
    {
        var d = NormalizeGuestPath(dir);
        return d == "/" ? "/" + name : d + "/" + name;
    }

    static string EntryDisplayName(string path)
    {
        var trimmed = path.TrimEnd('/');
        int idx = trimmed.LastIndexOf('/');
        return idx >= 0 && idx + 1 < trimmed.Length ? trimmed[(idx + 1)..] : (path.Length == 0 ? "/" : path);
    }

    static string SanitizeFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        var clean = new string(name.Trim().Where(c => c != '/' && c != '\\' && !char.IsControl(c)).ToArray());
        return clean is "." or ".." ? "" : clean;
    }

    static string FormatFileSize(long? bytes)
    {
        if (bytes is not { } b || b < 0) return "—";
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        double value = b;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1) { value /= 1024; unit++; }
        return unit == 0
            ? $"{b.ToString(CultureInfo.InvariantCulture)} B"
            : $"{value.ToString("0.#", CultureInfo.InvariantCulture)} {units[unit]}";
    }
}
