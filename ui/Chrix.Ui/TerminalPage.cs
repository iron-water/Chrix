// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text;
using System.Threading.Channels;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Chrix.Sdk;
using Chrix.Sdk.Generated;
using static Chrix.Sdk.Generated.MachineMethods;

namespace Chrix.Ui;

public sealed partial class ChrixManagementView
{
    sealed class TerminalRun(CancellationToken parent)
    {
        internal readonly CancellationTokenSource Stop = CancellationTokenSource.CreateLinkedTokenSource(parent);
        internal readonly Channel<byte[]> Input = Channel.CreateBounded<byte[]>(32);
        internal readonly Channel<(int Cols, int Rows)> Resize = Channel.CreateBounded<(int, int)>(new BoundedChannelOptions(1)
            { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });
        internal bool Opened;
    }

    enum TerminalStatusKind { Idle, SelectOpen, Unsupported, Opening, Connected, Disconnected, Stalled, Ended, Exited, Custom }

    const int TerminalFontMin = 11;
    const int TerminalFontMax = 22;

    readonly TextBlock terminalTitle = new() { FontSize = 22, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily(Fluent2Tokens.FontDisplay) };
    readonly TextBlock terminalSubtitle = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock terminalFocusHint = new() { FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock terminalFontLabel = new() { FontSize = 12, FontWeight = FontWeight.Medium, VerticalAlignment = VerticalAlignment.Center, MinWidth = 34, TextAlignment = TextAlignment.Center };
    readonly TextBlock terminalState = Text(UiStrings.T("term.select_running"), "TerminalState");
    readonly TextBox terminalInput = Field("TerminalText", UiStrings.T("term.input_hint"), 2048);
    readonly TextBox terminalOutput = new()
    {
        Name = "TerminalOutput",
        FontFamily = new FontFamily(Fluent2Tokens.FontMono),
        FontSize = 14,
        IsReadOnly = true,
        AcceptsReturn = true,
        TextWrapping = TextWrapping.NoWrap,
        MinHeight = 180,
        BorderThickness = new Thickness(0),
        Background = Brushes.Transparent,
        Padding = new Thickness(2),
        CornerRadius = new CornerRadius(0)
    };
    readonly TerminalScreen screen = new();

    Button? termOpenBtn, termCloseBtn, termInterruptBtn, termSendBtn, termClearBtn, termCopyBtn, termFontDownBtn, termFontUpBtn, termWtBtn;
    Border? termStatusPill, termInfoBar;
    Ellipse? termStatusDot;
    TextBlock? termStatusPillLabel;
    TerminalRun? terminal;
    TerminalStatusKind terminalStatusKind = TerminalStatusKind.Idle;
    string terminalStatusName = "";
    string terminalCustomMessage = "";
    int terminalStatusCols = 80, terminalStatusRows = 24, terminalExitCode;
    int terminalFontSize = 14;
    bool terminalEventsWired;

    Control BuildTerminal()
    {
        var darkFg = new SolidColorBrush(Color.Parse("#E6EDF3"));
        terminalOutput.Foreground = darkFg;
        terminalOutput.CaretBrush = darkFg;
        terminalOutput.SelectionBrush = new SolidColorBrush(Color.Parse("#4458A6FF"));
        terminalOutput.SelectionForegroundBrush = darkFg;
        terminalOutput.Resources["TextControlBackground"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlBackgroundPointerOver"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlBackgroundFocused"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlBorderBrush"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlBorderBrushPointerOver"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlBorderBrushFocused"] = Brushes.Transparent;
        terminalOutput.Resources["TextControlForeground"] = darkFg;
        terminalOutput.Resources["TextControlForegroundPointerOver"] = darkFg;
        terminalOutput.Resources["TextControlForegroundFocused"] = darkFg;
        terminalOutput.FontSize = terminalFontSize;

        terminalTitle.Bind(TextBlock.ForegroundProperty, terminalTitle.GetResourceObservable("F2TextPrimaryBrush"));
        terminalSubtitle.Bind(TextBlock.ForegroundProperty, terminalSubtitle.GetResourceObservable("F2TextSecondaryBrush"));
        terminalFocusHint.Bind(TextBlock.ForegroundProperty, terminalFocusHint.GetResourceObservable("F2TextTertiaryBrush"));
        terminalFontLabel.Bind(TextBlock.ForegroundProperty, terminalFontLabel.GetResourceObservable("F2TextSecondaryBrush"));

        if (!terminalEventsWired)
        {
            terminalEventsWired = true;
            terminalOutput.AddHandler(KeyDownEvent, TerminalKeyDown, RoutingStrategies.Tunnel);
            terminalOutput.AddHandler(TextInputEvent, (_, e) =>
            {
                if (terminal?.Opened == true && e.Text is { Length: > 0 and <= 2048 } text)
                {
                    SendTerminal(text);
                    e.Handled = true;
                }
            }, RoutingStrategies.Tunnel);
            terminalOutput.SizeChanged += (_, _) => RecalculateTerminalGeometry();
            terminalInput.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Enter) { SubmitTerminalInput(); e.Handled = true; }
            };
        }

        (termStatusPill, termStatusDot, termStatusPillLabel) = Fluent2Controls.StatusPill(UiStrings.T("common.disconnected"), BadgeTone.Neutral);

        var statusStrip = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        termInfoBar = Fluent2Controls.InfoBar(Fluent2Icons.Terminal, terminalState, BadgeTone.Info);
        statusStrip.Children.Add(termInfoBar);
        termStatusPill.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(termStatusPill, 1);
        statusStrip.Children.Add(termStatusPill);

        termOpenBtn = Command("OpenTerminal", UiStrings.T("term.open"), StartTerminal,
            () => Editing && Selected?.State == MachineState.Running && Has(MachineCapabilities.Pty) && terminal == null);
        Fluent2Controls.StylePrimaryButton(termOpenBtn);

        termCloseBtn = Command("CloseTerminal", UiStrings.T("term.close"), () => StopTerminal(), () => terminal != null);
        Fluent2Controls.StyleSubtleButton(termCloseBtn);

        termInterruptBtn = Command("InterruptTerminal", UiStrings.T("term.ctrl_c"), () => SendTerminal("\u0003"), () => terminal?.Opened == true);
        Fluent2Controls.StyleSubtleButton(termInterruptBtn);

        termClearBtn = new Button { Name = "ClearScreen" };
        Fluent2Controls.StyleSubtleButton(termClearBtn);
        termClearBtn.Click += (_, _) =>
        {
            screen.Clear();
            terminalOutput.Text = "";
        };

        termCopyBtn = new Button { Name = "CopyScreen" };
        Fluent2Controls.StyleSubtleButton(termCopyBtn);
        termCopyBtn.Click += (_, _) => _ = CopyTerminalScreenAsync();

        termFontDownBtn = new Button { Name = "FontSmaller", Padding = new Thickness(9, 6) };
        Fluent2Controls.StyleSubtleButton(termFontDownBtn);
        termFontDownBtn.Click += (_, _) => SetTerminalFontSize(terminalFontSize - 1);

        termFontUpBtn = new Button { Name = "FontLarger", Padding = new Thickness(9, 6) };
        Fluent2Controls.StyleSubtleButton(termFontUpBtn);
        termFontUpBtn.Click += (_, _) => SetTerminalFontSize(terminalFontSize + 1);

        termWtBtn = new Button { Name = "OpenWindowsTerminal", IsVisible = !host.IsWorkspace };
        Fluent2Controls.StyleSubtleButton(termWtBtn);
        termWtBtn.Click += (_, _) =>
        {
            if (host.IsWorkspace) return;
            bool ok = TryLaunchWindowsTerminal(Selected?.Key.Name);
            feedback.Text = UiStrings.T(ok ? "term.wt_launched" : "term.wt_missing");
        };

        var fontGroup = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 4,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { termFontDownBtn, terminalFontLabel, termFontUpBtn }
        };

        var toolbarRow = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 6, LineSpacing = 6 };
        toolbarRow.Children.AddRange([termOpenBtn, termCloseBtn, termInterruptBtn, termClearBtn, termCopyBtn, fontGroup, termWtBtn]);
        var toolbarCard = Fluent2Controls.Card(toolbarRow, new Thickness(10, 8));

        var viewport = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(14, 12),
            ClipToBounds = true,
            Child = terminalOutput
        };
        viewport.Bind(Border.BackgroundProperty, viewport.GetResourceObservable("F2TerminalBgBrush"));
        viewport.Bind(Border.BorderBrushProperty, viewport.GetResourceObservable("F2TerminalBorderBrush"));

        terminalInput.CornerRadius = Fluent2Tokens.RadiusButton;
        terminalInput.MinWidth = 180;
        termSendBtn = Command("SendTerminal", UiStrings.T("term.send"), SubmitTerminalInput, () => terminal?.Opened == true);
        Fluent2Controls.StylePrimaryButton(termSendBtn);

        var inputGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        inputGrid.Children.Add(terminalInput);
        Grid.SetColumn(termSendBtn, 1);
        inputGrid.Children.Add(termSendBtn);
        var inputCard = Fluent2Controls.Card(new StackPanel { Spacing = 6, Children = { inputGrid, terminalFocusHint } }, new Thickness(12, 10));

        var top = new StackPanel { Spacing = 10, Margin = new Thickness(0, 0, 0, 10) };
        top.Children.AddRange([toolbarCard, statusStrip]);

        var panel = new DockPanel { LastChildFill = true, Margin = new Thickness(20, 16) };
        DockPanel.SetDock(top, Dock.Top);
        DockPanel.SetDock(inputCard, Dock.Bottom);
        inputCard.Margin = new Thickness(0, 10, 0, 0);
        panel.Children.AddRange([top, inputCard, viewport]);

        UpdateTerminalLocale();
        return panel;
    }

    void SubmitTerminalInput()
    {
        if (terminal?.Opened != true || terminalInput.Text is not { Length: > 0 } input) return;
        if (SendTerminal(input + "\r")) terminalInput.Text = "";
    }

    void SetTerminalFontSize(int next)
    {
        int clamped = Math.Clamp(next, TerminalFontMin, TerminalFontMax);
        if (clamped == terminalFontSize) return;
        terminalFontSize = clamped;
        terminalOutput.FontSize = clamped;
        terminalFontLabel.Text = $"{clamped}px";
        RecalculateTerminalGeometry();
    }

    void RecalculateTerminalGeometry()
    {
        if (terminalOutput.Bounds.Width < 40 || terminalOutput.Bounds.Height < 30) return;
        // A fixed-pitch approximation; never derive geometry from guest escape sequences.
        double charWidth = Math.Max(6.0, terminalFontSize * 0.61);
        double lineHeight = Math.Max(12.0, terminalFontSize * 1.32);
        int cols = Math.Clamp((int)((terminalOutput.Bounds.Width - 20) / charWidth), 24, 200);
        int rows = Math.Clamp((int)((terminalOutput.Bounds.Height - 12) / lineHeight), 6, 80);
        if (cols == screen.Cols && rows == screen.Rows) return;
        var handle = terminal;
        if (handle != null) handle.Resize.Writer.TryWrite((cols, rows));
        else { screen.Resize(cols, rows); terminalOutput.Text = screen.Render(); }
    }

    async Task CopyTerminalScreenAsync()
    {
        string text = terminalOutput.Text ?? "";
        if (TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard) return;
        try
        {
            await clipboard.SetTextAsync(text);
            feedback.Text = UiStrings.T("common.copied");
        }
        catch (Exception e) when (Recoverable(e)) { }
    }

    void SetTerminalStatus(TerminalStatusKind kind, string name = "", int cols = 80, int rows = 24, int exitCode = 0, string custom = "")
    {
        terminalStatusKind = kind;
        terminalStatusName = name;
        terminalStatusCols = cols;
        terminalStatusRows = rows;
        terminalExitCode = exitCode;
        terminalCustomMessage = custom;
        RenderTerminalStatus();
    }

    void RenderTerminalStatus()
    {
        terminalState.Text = terminalStatusKind switch
        {
            TerminalStatusKind.SelectOpen => UiStrings.T("term.select_open"),
            TerminalStatusKind.Unsupported => UiStrings.T("term.unsupported"),
            TerminalStatusKind.Opening => UiStrings.F("term.opening", terminalStatusName),
            TerminalStatusKind.Connected => UiStrings.F("term.connected", terminalStatusName, terminalStatusCols, terminalStatusRows),
            TerminalStatusKind.Disconnected => UiStrings.T("term.disconnected"),
            TerminalStatusKind.Stalled => UiStrings.T("term.stalled"),
            TerminalStatusKind.Ended => UiStrings.T("term.ended"),
            TerminalStatusKind.Exited => UiStrings.F("term.exited", terminalExitCode),
            TerminalStatusKind.Custom => terminalCustomMessage,
            _ => UiStrings.T("term.select_running")
        };

        BadgeTone tone = terminalStatusKind switch
        {
            TerminalStatusKind.Connected => BadgeTone.Success,
            TerminalStatusKind.Opening => BadgeTone.Warning,
            TerminalStatusKind.Stalled or TerminalStatusKind.Custom => BadgeTone.Danger,
            _ => BadgeTone.Neutral
        };
        if (termStatusPill != null && termStatusPillLabel != null)
        {
            string pillText = terminalStatusKind switch
            {
                TerminalStatusKind.Connected => UiStrings.T("state.running"),
                TerminalStatusKind.Opening => UiStrings.T("state.starting"),
                TerminalStatusKind.Stalled => UiStrings.T("state.failed"),
                _ => UiStrings.T("common.disconnected")
            };
            termStatusPillLabel.Text = pillText;
            Fluent2Controls.ApplyBadgeTone(termStatusPill, termStatusDot, termStatusPillLabel, tone);
        }
        if (termInfoBar != null)
            Fluent2Controls.SetInfoBarTone(termInfoBar, tone == BadgeTone.Neutral ? BadgeTone.Info : tone);
    }

    void UpdateTerminalAvailability()
    {
        if (!Has(MachineCapabilities.Pty) && terminal is null)
            SetTerminalStatus(TerminalStatusKind.Unsupported);
        else if (terminal is null && terminalStatusKind == TerminalStatusKind.Unsupported)
            SetTerminalStatus(TerminalStatusKind.SelectOpen);

        if (termFontDownBtn != null) termFontDownBtn.IsEnabled = terminalFontSize > TerminalFontMin;
        if (termFontUpBtn != null) termFontUpBtn.IsEnabled = terminalFontSize < TerminalFontMax;
        if (termClearBtn != null) termClearBtn.IsEnabled = !disposed;
        if (termCopyBtn != null) termCopyBtn.IsEnabled = !disposed;
        if (termWtBtn != null)
        {
            termWtBtn.IsVisible = !host.IsWorkspace;
            termWtBtn.IsEnabled = !disposed && !host.IsWorkspace;
        }
    }

    void UpdateTerminalLocale()
    {
        terminalTitle.Text = UiStrings.T("term.title");
        terminalSubtitle.Text = UiStrings.T("term.subtitle");
        terminalFocusHint.Text = UiStrings.T("term.focus_hint");
        terminalInput.PlaceholderText = UiStrings.T("term.input_hint");
        terminalFontLabel.Text = $"{terminalFontSize}px";

        if (termOpenBtn != null) Fluent2Controls.ButtonWithIcon(termOpenBtn, Fluent2Icons.Play, UiStrings.T("term.open"), accent: true);
        if (termCloseBtn != null) Fluent2Controls.ButtonWithIcon(termCloseBtn, Fluent2Icons.Stop, UiStrings.T("term.close"));
        if (termInterruptBtn != null) termInterruptBtn.Content = UiStrings.T("term.ctrl_c");
        if (termSendBtn != null) termSendBtn.Content = UiStrings.T("term.send");
        if (termClearBtn != null) Fluent2Controls.ButtonWithIcon(termClearBtn, Fluent2Icons.Trash, UiStrings.T("term.clear_screen"));
        if (termCopyBtn != null) Fluent2Controls.ButtonWithIcon(termCopyBtn, Fluent2Icons.Copy, UiStrings.T("term.copy_output"));
        if (termFontDownBtn != null) termFontDownBtn.Content = UiStrings.T("term.font_smaller");
        if (termFontUpBtn != null) termFontUpBtn.Content = UiStrings.T("term.font_larger");
        if (termWtBtn != null) Fluent2Controls.ButtonWithIcon(termWtBtn, Fluent2Icons.External, UiStrings.T("common.open_wt"));

        RenderTerminalStatus();
    }

    void TerminalKeyDown(object? sender, KeyEventArgs e)
    {
        if (terminal?.Opened != true || CurrentPage != Page.Terminal || presentationOccluded) return;
        string? bytes = (e.KeyModifiers, e.Key) switch
        {
            (KeyModifiers.Control, Key.C) when terminalOutput.SelectionStart == terminalOutput.SelectionEnd => "\u0003",
            (KeyModifiers.Control, Key.D) => "\u0004",
            (KeyModifiers.Control, Key.Z) => "\u001a",
            (KeyModifiers.None, Key.Enter) => "\r",
            (KeyModifiers.None, Key.Back) => "\u007f",
            (KeyModifiers.None, Key.Escape) => "\u001b",
            (KeyModifiers.None, Key.Up) => "\u001b[A",
            (KeyModifiers.None, Key.Down) => "\u001b[B",
            (KeyModifiers.None, Key.Right) => "\u001b[C",
            (KeyModifiers.None, Key.Left) => "\u001b[D",
            (KeyModifiers.None, Key.Home) => "\u001b[H",
            (KeyModifiers.None, Key.End) => "\u001b[F",
            (KeyModifiers.None, Key.Delete) => "\u001b[3~",
            (KeyModifiers.None, Key.Tab) => "\t",
            _ => null
        };
        if (bytes != null) { SendTerminal(bytes); e.Handled = true; }
    }

    bool SendTerminal(string text)
    {
        if (terminal is not { Opened: true } write || CurrentPage != Page.Terminal || presentationOccluded || text.Length > 2049) return false;
        if (write.Input.Writer.TryWrite(Encoding.UTF8.GetBytes(text))) return true;
        StopTerminal();
        SetTerminalStatus(TerminalStatusKind.Stalled);
        return false;
    }

    void StartTerminal()
    {
        if (Selected is not { Key: var key } || connection?.Client is not { } control) return;
        screen.Clear();
        terminalOutput.Text = "";
        terminalInput.Text = "";
        var run = new TerminalRun(context.Token);
        terminal = run;
        SetTerminalStatus(TerminalStatusKind.Opening, name: key.Name);
        UpdateControls();
        _ = RunTerminal(run, key, control.PipeName, revision);
    }

    void StopTerminal(bool clearScreen = false)
    {
        if (terminal is { } old)
        {
            terminal = null;
            old.Stop.Cancel();
            SetTerminalStatus(TerminalStatusKind.Disconnected);
        }
        if (clearScreen)
        {
            screen.Clear();
            terminalOutput.Text = terminalInput.Text = "";
            SetTerminalStatus(TerminalStatusKind.SelectOpen);
        }
        UpdateControls();
    }

    // One dedicated control connection per PTY. In addition to exact pty.close, its
    // disconnect retires broker-owned jobs/streams even when pty.open lost its reply.
    async Task RunTerminal(TerminalRun run, ChrixMachineIdentity key, string controlPipe, int rev)
    {
        var stop = run.Stop.Token;
        MachineClient? client = null;
        Stream? input = null, output = null;
        OpenedPty? opened = null;
        Task? reader = null, writer = null, resizer = null;
        try
        {
            using (var begin = Deadline(stop, 24))
            {
                client = await host.Connect(begin.Token);
                if (!string.Equals(client.PipeName, controlPipe, StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException();
                client.RequireCapability(MachineCapabilities.Pty);
                var stdin = await client.OpenStreamAsync("upload", begin.Token);
                input = stdin.Stream;
                var stdout = await client.OpenStreamAsync("download", begin.Token);
                output = stdout.Stream;
                var args = new PtyOpenParams
                {
                    Name = key.Name,
                    ExpectedId = key.InstanceId,
                    Cols = screen.Cols,
                    Rows = screen.Rows,
                    Stdin = stdin.StreamId,
                    Stdout = stdout.StreamId
                };
                reader = ReadScreen(run, output, stop);
                opened = Decode<OpenedPty>(await Mutate(client, PtyOpen, args, key, rev, begin.Token));
                stop.ThrowIfCancellationRequested();
                if (!ReferenceEquals(run, terminal)) return;
                run.Opened = true;
                SetTerminalStatus(TerminalStatusKind.Connected, name: key.Name, cols: args.Cols, rows: args.Rows);
                UpdateControls();
                terminalOutput.Focus();
            }
            writer = WriteInput(run, input, stop);
            resizer = ResizeTerminal(run, client, opened, key, stop);
            await await Task.WhenAny(reader, writer, resizer);
            if (ReferenceEquals(run, terminal))
            {
                SetTerminalStatus(TerminalStatusKind.Ended);
                try
                {
                    using var wait = Deadline(stop, 2);
                    var result = Decode<ExitResult>(await client.CallAsync(ExecWait, new ExecWaitParams
                        { Name = key.Name, ExpectedId = key.InstanceId, ExecutionId = opened.ExecutionId, TimeoutMs = 1000 }, wait.Token));
                    if (ReferenceEquals(run, terminal))
                        SetTerminalStatus(TerminalStatusKind.Exited, exitCode: result.Exit);
                }
                catch (Exception e) when (Recoverable(e)) { }
            }
        }
        catch (Exception e) when (Recoverable(e))
        {
            if (ReferenceEquals(run, terminal))
                SetTerminalStatus(TerminalStatusKind.Custom, custom: Explain(e));
        }
        finally
        {
            run.Stop.Cancel();
            if (opened is not null && client is not null)
            {
                try
                {
                    using var cleanup = Deadline(CancellationToken.None, 2);
                    await client.CallAsync(PtyClose, new PtyCloseParams { Name = key.Name, ExpectedId = key.InstanceId, PtyId = opened.PtyId }, cleanup.Token);
                }
                catch (Exception e) when (Recoverable(e)) { }
            }
            // Disposal unblocks raw I/O even if the guest is no longer servicing it.
            input?.Dispose();
            output?.Dispose();
            if (client != null) await client.DisposeAsync();
            foreach (Task? pending in new[] { reader, writer, resizer })
                if (pending is not null) try { await pending; } catch (Exception e) when (Recoverable(e)) { }
            run.Stop.Dispose();
            if (ReferenceEquals(run, terminal)) { terminal = null; UpdateControls(); }
        }
    }

    async Task ReadScreen(TerminalRun run, Stream output, CancellationToken stop)
    {
        using var reader = new StreamReader(output, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        var buffer = new char[2048];
        int n;
        while ((n = await reader.ReadAsync(buffer.AsMemory(), stop)) != 0)
        {
            if (!ReferenceEquals(run, terminal)) return;
            screen.Append(buffer.AsSpan(0, n));
            terminalOutput.Text = screen.Render();
            // Yield even for a saturated pipe so the UI remains responsive; awaiting raw
            // reads bounds queued output rather than posting an unbounded list of UI updates.
            await Task.Delay(16, stop);
        }
    }

    static async Task WriteInput(TerminalRun run, Stream input, CancellationToken stop)
    {
        await foreach (var bytes in run.Input.Reader.ReadAllAsync(stop))
            await input.WriteAsync(bytes, stop);
    }

    async Task ResizeTerminal(TerminalRun run, MachineClient client, OpenedPty opened, ChrixMachineIdentity key, CancellationToken stop)
    {
        await foreach (var (cols, rows) in run.Resize.Reader.ReadAllAsync(stop))
        {
            _ = await Read<PtySize>(client, PtyResize,
                new PtyResizeParams { Name = key.Name, ExpectedId = key.InstanceId, PtyId = opened.PtyId, Cols = cols, Rows = rows }, stop);
            if (!ReferenceEquals(run, terminal)) return;
            screen.Resize(cols, rows);
            SetTerminalStatus(TerminalStatusKind.Connected, name: key.Name, cols: cols, rows: rows);
            terminalOutput.Text = screen.Render();
        }
    }

    /// <summary>Launch the standalone Windows Terminal Chrix profile or tools/chrix-terminal.ps1 safely.
    /// Never call from a workspace host. Returns false if wt.exe or the script is unavailable.</summary>
    internal static bool TryLaunchWindowsTerminal(string? machineName = null)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            string? wt = FindExecutableOnPath("wt.exe") ??
                CheckExistingFile(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "wt.exe"));
            string? script = FindTerminalScript();
            if (wt == null || script == null) return false;

            string? safeName = machineName != null && ValidName(machineName) ? machineName : null;
            var start = new ProcessStartInfo(wt) { UseShellExecute = false };
            if (safeName == null && HasWindowsTerminalChrixProfile())
            {
                start.ArgumentList.Add("-p");
                start.ArgumentList.Add("Chrix");
            }
            else
            {
                string pwsh = FindExecutableOnPath("pwsh.exe") ??
                    CheckExistingFile(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe")) ??
                    "powershell.exe";
                start.ArgumentList.Add(pwsh);
                start.ArgumentList.Add("-NoProfile");
                start.ArgumentList.Add("-File");
                start.ArgumentList.Add(script);
                if (safeName != null)
                {
                    start.ArgumentList.Add("-EnvName");
                    start.ArgumentList.Add(safeName);
                }
            }
            using var _ = Process.Start(start);
            return true;
        }
        catch
        {
            return false;
        }
    }

    static string? FindTerminalScript()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir != null; i++, dir = dir.Parent)
        {
            var candidate = System.IO.Path.Combine(dir.FullName, "tools", "chrix-terminal.ps1");
            if (File.Exists(candidate)) return candidate;
            var flat = System.IO.Path.Combine(dir.FullName, "chrix-terminal.ps1");
            if (File.Exists(flat)) return flat;
        }
        return null;
    }

    static string? FindExecutableOnPath(string fileName)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv)) return null;
        foreach (var entry in pathEnv.Split(System.IO.Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = System.IO.Path.Combine(entry.Trim(), fileName);
                if (File.Exists(candidate)) return candidate;
            }
            catch { }
        }
        return null;
    }

    static string? CheckExistingFile(string path) => File.Exists(path) ? path : null;

    static bool HasWindowsTerminalChrixProfile()
    {
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData)) return false;
            var packages = System.IO.Path.Combine(localAppData, "Packages");
            var settingsPaths = new List<string>();
            if (Directory.Exists(packages))
            {
                foreach (var pkg in Directory.EnumerateDirectories(packages, "Microsoft.WindowsTerminal*"))
                    settingsPaths.Add(System.IO.Path.Combine(pkg, "LocalState", "settings.json"));
            }
            settingsPaths.Add(System.IO.Path.Combine(localAppData, "Microsoft", "Windows Terminal", "settings.json"));
            foreach (var p in settingsPaths)
            {
                if (!File.Exists(p)) continue;
                var json = File.ReadAllText(p);
                if (json.Contains("{9d6c2c48-26a4-4f8b-9f1a-3b5c7d9e0f12}", StringComparison.OrdinalIgnoreCase) ||
                    json.Contains("\"name\": \"Chrix\"", StringComparison.OrdinalIgnoreCase) ||
                    json.Contains("\"name\":\"Chrix\"", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { }
        return false;
    }
}
