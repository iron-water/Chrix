// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Platform;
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
    sealed class DesktopPrefs
    {
        public string? Theme { get; set; }
        public string? Language { get; set; }
    }

    static readonly JsonSerializerOptions PrefsJson = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    static readonly Lock PrefsLock = new();

    Window? window;
    ChrixManagementView? pages;
    TrayIcon? tray;
    NativeMenuItem? openMenuItem;
    NativeMenuItem? terminalMenuItem;
    NativeMenuItem? quitMenuItem;
    WindowIcon? icon;
    readonly CancellationTokenSource appStop = new();
    bool daemonUnavailable;
    bool quitting;

    public override void Initialize()
    {
        LoadPreferences();
        Styles.Add(new FluentTheme());
        Fluent2Tokens.Install(Resources);
        Fluent2Tokens.ApplyTheme(ChrixUiPreferences.Theme);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            icon = CreateIcon();
            var menu = new NativeMenu();
            openMenuItem = new NativeMenuItem(UiStrings.T("tray.open"));
            terminalMenuItem = new NativeMenuItem(UiStrings.T("tray.terminal"));
            quitMenuItem = new NativeMenuItem(UiStrings.T("tray.quit"));
            openMenuItem.Click += (_, _) => ShowWindow(desktop);
            terminalMenuItem.Click += (_, _) => TryLaunchWindowsTerminal();
            quitMenuItem.Click += (_, _) => Quit(desktop);
            menu.Items.Add(openMenuItem);
            menu.Items.Add(terminalMenuItem);
            menu.Items.Add(new NativeMenuItemSeparator());
            menu.Items.Add(quitMenuItem);

            tray = new() { Icon = icon, ToolTipText = FormatTrayTooltip(), IsVisible = true, Menu = menu };
            tray.Clicked += (_, _) => ShowWindow(desktop);
            TrayIcon.SetIcons(this, new TrayIcons { tray });

            ChrixUiPreferences.ThemeChanged += OnThemeChanged;
            ChrixUiPreferences.LanguageChanged += OnLanguageChanged;

            desktop.Exit += (_, _) => Cleanup();
            if (options.Resident) _ = WarmResident(appStop.Token);
            if (!options.Tray) Dispatcher.UIThread.Post(() => ShowWindow(desktop));
        }
        base.OnFrameworkInitializationCompleted();
    }

    void OnThemeChanged() => SavePreferences();

    void OnLanguageChanged()
    {
        SavePreferences();
        if (quitting) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (quitting) return;
            if (openMenuItem != null) openMenuItem.Header = UiStrings.T("tray.open");
            if (terminalMenuItem != null) terminalMenuItem.Header = UiStrings.T("tray.terminal");
            if (quitMenuItem != null) quitMenuItem.Header = UiStrings.T("tray.quit");
            if (tray != null) tray.ToolTipText = FormatTrayTooltip();
            if (window != null) window.Title = UiStrings.T("app.title");
        });
    }

    string FormatTrayTooltip() => daemonUnavailable
        ? UiStrings.T("tray.unavailable")
        : "Chrix · " + options.ModeLabel;

    void ShowWindow(IClassicDesktopStyleApplicationLifetime desktop)
    {
        if (quitting) return;
        if (window == null)
        {
            pages = new(ChrixUiHostOptions.Standalone(connector.ConnectAsync, wayland, options.ModeLabel, audio));
            window = new()
            {
                Title = UiStrings.T("app.title"),
                Width = 1320,
                Height = 860,
                MinWidth = 860,
                MinHeight = 560,
                Content = pages,
                Icon = icon,
                WindowStartupLocation = WindowStartupLocation.CenterScreen,
                TransparencyLevelHint =
                [
                    WindowTransparencyLevel.Mica,
                    WindowTransparencyLevel.AcrylicBlur,
                    WindowTransparencyLevel.None
                ]
            };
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
            daemonUnavailable = true;
            if (!quitting && tray is { } current) current.ToolTipText = FormatTrayTooltip();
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
        ChrixUiPreferences.ThemeChanged -= OnThemeChanged;
        ChrixUiPreferences.LanguageChanged -= OnLanguageChanged;
        appStop.Cancel();
        appStop.Dispose();
        pages?.Dispose();
        tray?.Dispose();
    }

    // Persists only non-sensitive UI theme and language preferences. Zero secrets, machine records, or logs.
    static string? GetPreferencesPath()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return string.IsNullOrWhiteSpace(localAppData) ? null : Path.Combine(localAppData, "Chrix", "desktop-prefs.json");
    }

    static void LoadPreferences()
    {
        try
        {
            var path = GetPreferencesPath();
            if (path == null || !File.Exists(path)) return;
            var info = new FileInfo(path);
            if (info.Length is <= 0 or > 4096) return;
            var prefs = JsonSerializer.Deserialize<DesktopPrefs>(File.ReadAllText(path), PrefsJson);
            if (prefs == null) return;
            if (Enum.TryParse<ChrixThemeMode>(prefs.Theme, ignoreCase: true, out var theme))
                ChrixUiPreferences.SetThemeSilent(theme);
            if (Enum.TryParse<ChrixUiLanguage>(prefs.Language, ignoreCase: true, out var language))
                ChrixUiPreferences.SetLanguageSilent(language);
        }
        catch { }
    }

    static void SavePreferences()
    {
        lock (PrefsLock)
        {
            try
            {
                var path = GetPreferencesPath();
                if (path == null) return;
                var dir = Path.GetDirectoryName(path);
                if (string.IsNullOrEmpty(dir)) return;
                Directory.CreateDirectory(dir);
                var payload = JsonSerializer.Serialize(new DesktopPrefs
                {
                    Theme = ChrixUiPreferences.Theme.ToString(),
                    Language = ChrixUiPreferences.Language.ToString()
                }, PrefsJson);
                var temp = path + ".tmp";
                File.WriteAllText(temp, payload);
                File.Move(temp, path, overwrite: true);
            }
            catch { }
        }
    }

    static bool TryLaunchWindowsTerminal()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            string? wt = FindExecutableOnPath("wt.exe");
            if (wt == null)
            {
                var appAlias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "wt.exe");
                if (File.Exists(appAlias)) wt = appAlias;
            }
            string? script = null;
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int i = 0; i < 8 && dir != null; i++, dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, "tools", "chrix-terminal.ps1");
                if (File.Exists(candidate)) { script = candidate; break; }
                var flat = Path.Combine(dir.FullName, "chrix-terminal.ps1");
                if (File.Exists(flat)) { script = flat; break; }
            }
            if (wt == null || script == null) return false;

            var start = new ProcessStartInfo(wt) { UseShellExecute = false };
            if (HasWindowsTerminalChrixProfile())
            {
                start.ArgumentList.Add("-p");
                start.ArgumentList.Add("Chrix");
            }
            else
            {
                var pfPwsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe");
                string pwsh = FindExecutableOnPath("pwsh.exe") ?? (File.Exists(pfPwsh) ? pfPwsh : "powershell.exe");
                start.ArgumentList.Add(pwsh);
                start.ArgumentList.Add("-NoProfile");
                start.ArgumentList.Add("-File");
                start.ArgumentList.Add(script);
            }
            using var _ = Process.Start(start);
            return true;
        }
        catch { return false; }
    }

    static string? FindExecutableOnPath(string fileName)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv)) return null;
        foreach (var entry in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(entry.Trim(), fileName);
                if (File.Exists(candidate)) return candidate;
            }
            catch { }
        }
        return null;
    }

    static bool HasWindowsTerminalChrixProfile()
    {
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData)) return false;
            var settingsPaths = new List<string>();
            var packages = Path.Combine(localAppData, "Packages");
            if (Directory.Exists(packages))
            {
                foreach (var pkg in Directory.EnumerateDirectories(packages, "Microsoft.WindowsTerminal*"))
                    settingsPaths.Add(Path.Combine(pkg, "LocalState", "settings.json"));
            }
            settingsPaths.Add(Path.Combine(localAppData, "Microsoft", "Windows Terminal", "settings.json"));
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

    static WindowIcon CreateIcon()
    {
        try
        {
            using var stream = AssetLoader.Open(new Uri("avares://Chrix.Desktop/Assets/chrix-icon.ico"));
            return new WindowIcon(stream);
        }
        catch
        {
            return CreateFallbackIcon();
        }
    }

    // Fallback deterministic 32-bit .ico used only if asset loading fails.
    static WindowIcon CreateFallbackIcon()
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
