// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Chrix.Ui;
using Chrix.Wayland;

namespace Chrix.Desktop;

public static class ChrixDesktopHost
{
    /// <summary>Compose the P6 renderer and the standalone sound seam in the trusted Desktop host.
    /// Call on an STA thread. The sound presenter exists only on this standalone entry; a FuFuCode
    /// workspace host never receives one (no bypass of Fumo capabilities or locks).</summary>
    public static int Run(string[] args, IChrixWaylandPresenter? wayland = null, IChrixAudioPresenter? audio = null)
    {
        if (!OperatingSystem.IsWindows()) return 2;
        DesktopOptions options;
        DaemonConnection connector;
        try { options = DesktopOptions.Parse(args); connector = new(options); }
        catch (ArgumentException) { return 2; }
        return AppBuilder.Configure(() => new DesktopApp(options, connector, wayland ?? new WaylandPresentationPresenter(),
                audio ?? new DesktopAudioPresenter())).UsePlatformDetect().WithInterFont()
            .StartWithClassicDesktopLifetime([], ShutdownMode.OnExplicitShutdown);
    }
}

internal static class Program
{
    [STAThread]
    public static int Main(string[] args) => ChrixDesktopHost.Run(args);
}

internal sealed class DesktopApp(DesktopOptions options, DaemonConnection connector, IChrixWaylandPresenter? wayland, IChrixAudioPresenter? audio) : Application
{
    Window? window;
    ChrixManagementView? pages;
    TrayIcon? tray;
    WindowIcon? icon;
    readonly CancellationTokenSource appStop = new();
    bool quitting;

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            icon = CreateIcon();
            var menu = new NativeMenu();
            var open = new NativeMenuItem("Open Chrix");
            var quit = new NativeMenuItem("Quit Desktop");
            open.Click += (_, _) => ShowWindow(desktop);
            quit.Click += (_, _) => Quit(desktop);
            menu.Items.Add(open);
            menu.Items.Add(quit);
            tray = new() { Icon = icon, ToolTipText = "Chrix · " + options.ModeLabel, IsVisible = true, Menu = menu };
            tray.Clicked += (_, _) => ShowWindow(desktop);
            TrayIcon.SetIcons(this, new TrayIcons { tray });
            desktop.Exit += (_, _) => Cleanup();
            if (options.Resident) _ = WarmResident(appStop.Token);
            if (!options.Tray) Dispatcher.UIThread.Post(() => ShowWindow(desktop));
        }
        base.OnFrameworkInitializationCompleted();
    }

    void ShowWindow(IClassicDesktopStyleApplicationLifetime desktop)
    {
        if (quitting) return;
        if (window == null)
        {
            pages = new(ChrixUiHostOptions.Standalone(connector.ConnectAsync, wayland, options.ModeLabel, audio));
            window = new() { Title = "Chrix", Width = 1220, Height = 810, MinWidth = 720,
                MinHeight = 480, Content = pages, Icon = icon, WindowStartupLocation = WindowStartupLocation.CenterScreen };
            window.Closing += (_, e) =>
            {
                if (quitting || e.CloseReason != WindowCloseReason.WindowClosing) return;
                e.Cancel = true;
                pages.SetActive(false);
                window.Hide();
            };
            desktop.MainWindow = window;
        }
        window.Show();
        if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
        pages!.SetActive(true);
        window.Activate();
    }

    async Task WarmResident(CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(14));
        try { await using var resident = await connector.ConnectAsync(deadline.Token); }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or ArgumentException or
            OperationCanceledException or PlatformNotSupportedException or System.ComponentModel.Win32Exception or
            Chrix.Sdk.ChrixRpcException or Chrix.Sdk.ChrixProtocolException)
        {
            if (!quitting && tray is { } current) current.ToolTipText = "Chrix · daemon connection unavailable";
        }
    }

    void Quit(IClassicDesktopStyleApplicationLifetime desktop)
    {
        Cleanup();
        desktop.Shutdown();
    }

    void Cleanup()
    {
        if (quitting) return;
        quitting = true;
        appStop.Cancel();
        appStop.Dispose();
        pages?.Dispose();
        tray?.Dispose();
    }

    // A small embedded, deterministic 32-bit .ico (no asset/file lookup at launch).
    static WindowIcon CreateIcon()
    {
        const int n = 16, mask = n * 4, pixelBytes = n * n * 4;
        using var data = new MemoryStream();
        using (var writer = new BinaryWriter(data, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((ushort)0); writer.Write((ushort)1); writer.Write((ushort)1);
            writer.Write((byte)n); writer.Write((byte)n); writer.Write((ushort)0);
            writer.Write((ushort)1); writer.Write((ushort)32); writer.Write(40 + pixelBytes + mask); writer.Write(22);
            writer.Write(40); writer.Write(n); writer.Write(n * 2); writer.Write((ushort)1); writer.Write((ushort)32);
            writer.Write(0); writer.Write(pixelBytes + mask); writer.Write(0); writer.Write(0); writer.Write(0); writer.Write(0);
            for (int y = n - 1; y >= 0; --y)
                for (int x = 0; x < n; x++)
                {
                    bool mark = (x is >= 4 and <= 5 && y is >= 4 and <= 11) ||
                        (x is >= 6 and <= 11 && y is 4 or 5 or 10 or 11);
                    writer.Write(mark ? 0xffecfffeu : 0xff763c22u);
                }
            writer.Write(new byte[mask]);
        }
        data.Position = 0;
        return new WindowIcon(data);
    }
}
