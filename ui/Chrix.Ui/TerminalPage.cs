// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Threading.Channels;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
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

    readonly TextBlock terminalState = Text("Select a running machine.", "TerminalState");
    readonly TextBox terminalInput = Field("TerminalText", "Send text to guest and press Enter", 2048);
    readonly TextBox terminalOutput = new()
    {
        Name = "TerminalOutput", FontFamily = new FontFamily("Cascadia Mono, Consolas, monospace"), FontSize = 14,
        IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap, MinHeight = 150
    };
    readonly TerminalScreen screen = new();
    TerminalRun? terminal;

    Control BuildTerminal()
    {
        terminalOutput.AddHandler(KeyDownEvent, TerminalKeyDown, RoutingStrategies.Tunnel);
        terminalOutput.AddHandler(TextInputEvent, (_, e) =>
        {
            if (terminal?.Opened == true && e.Text is { Length: > 0 and <= 2048 } text) { SendTerminal(text); e.Handled = true; }
        }, RoutingStrategies.Tunnel);
        terminalOutput.SizeChanged += (_, _) =>
        {
            // A fixed-pitch approximation; never derive geometry from guest escape sequences.
            int cols = Math.Clamp((int)((terminalOutput.Bounds.Width - 24) / 8.5), 24, 200);
            int rows = Math.Clamp((int)((terminalOutput.Bounds.Height - 16) / 18), 6, 80);
            if (cols == screen.Cols && rows == screen.Rows) return;
            var handle = terminal;
            if (handle != null) handle.Resize.Writer.TryWrite((cols, rows));
            else { screen.Resize(cols, rows); terminalOutput.Text = screen.Render(); }
        };
        void Submit()
        {
            if (terminal?.Opened != true || terminalInput.Text is not { Length: > 0 } input) return;
            if (SendTerminal(input + "\r")) terminalInput.Text = "";
        }
        terminalInput.KeyDown += (_, e) => { if (e.Key == Key.Enter) { Submit(); e.Handled = true; } };
        var top = Stack(Title("Guest terminal"), terminalState,
            Row(Command("OpenTerminal", "Open guest shell", StartTerminal,
                () => Editing && Selected?.State == MachineState.Running && Has(MachineCapabilities.Pty) && terminal == null),
                Command("CloseTerminal", "Close terminal", () => StopTerminal(), () => terminal != null),
                Command("InterruptTerminal", "Ctrl+C", () => SendTerminal("\u0003"), () => terminal?.Opened == true),
                terminalInput, Command("SendTerminal", "Send + Enter", Submit, () => terminal?.Opened == true)),
            Text("Focus the output to type directly. This is a guest PTY, not a host shell."));
        var panel = new DockPanel { LastChildFill = true, Margin = new Avalonia.Thickness(12) };
        DockPanel.SetDock(top, Dock.Top);
        panel.Children.AddRange([top, terminalOutput]);
        return panel;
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
        terminalState.Text = "PTY input stalled; terminal closed instead of dropping keystrokes.";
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
        terminalState.Text = $"Opening guest PTY on {key.Name}…";
        UpdateControls();
        _ = RunTerminal(run, key, control.PipeName, revision);
    }

    void StopTerminal(bool clearScreen = false)
    {
        if (terminal is { } old)
        {
            terminal = null;
            old.Stop.Cancel();
            terminalState.Text = "Terminal disconnected.";
        }
        if (clearScreen)
        {
            screen.Clear();
            terminalOutput.Text = terminalInput.Text = "";
            terminalState.Text = "Select a running machine, then open a guest terminal.";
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
                var args = new PtyOpenParams { Name = key.Name, ExpectedId = key.InstanceId, Cols = screen.Cols, Rows = screen.Rows,
                    Stdin = stdin.StreamId, Stdout = stdout.StreamId };
                reader = ReadScreen(run, output, stop);
                opened = Decode<OpenedPty>(await Mutate(client, PtyOpen, args, key, rev, begin.Token));
                stop.ThrowIfCancellationRequested();
                if (!ReferenceEquals(run, terminal)) return;
                run.Opened = true;
                terminalState.Text = $"Guest PTY on {key.Name} · {args.Cols}×{args.Rows}";
                UpdateControls();
                terminalOutput.Focus();
            }
            writer = WriteInput(run, input, stop);
            resizer = ResizeTerminal(run, client, opened, key, stop);
            await await Task.WhenAny(reader, writer, resizer);
            if (ReferenceEquals(run, terminal))
            {
                terminalState.Text = "PTY stream ended (exit not yet confirmed).";
                try
                {
                    using var wait = Deadline(stop, 2);
                    var result = Decode<ExitResult>(await client.CallAsync(ExecWait, new ExecWaitParams
                        { Name = key.Name, ExpectedId = key.InstanceId, ExecutionId = opened.ExecutionId, TimeoutMs = 1000 }, wait.Token));
                    if (ReferenceEquals(run, terminal)) terminalState.Text = $"Guest terminal exited: {result.Exit}.";
                }
                catch (Exception e) when (Recoverable(e)) { }
            }
        }
        catch (Exception e) when (Recoverable(e))
        { if (ReferenceEquals(run, terminal)) terminalState.Text = Explain(e); }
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
            terminalState.Text = $"Guest PTY on {key.Name} · {cols}×{rows}";
            terminalOutput.Text = screen.Render();
        }
    }
}
