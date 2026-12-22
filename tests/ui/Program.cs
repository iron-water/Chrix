// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Chrix.Desktop;
using Chrix.Sdk;
using Chrix.Ui;

namespace Chrix.Ui.Tests;

public sealed class TestApp : Application
{
    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
        Fluent2Tokens.Install(Resources);
        Fluent2Tokens.ApplyTheme(ChrixThemeMode.Dark);
    }
}

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length is not (2 or 3) || !OperatingSystem.IsWindows())
        { Console.Error.WriteLine("usage: Chrix.Ui.Tests CHRIX_ROOT ISOLATED_ARTIFACTS_DIRECTORY [SCREENSHOT_DIR] (Windows)"); return 2; }
        string root = Path.GetFullPath(args[0]), scratch = Path.GetFullPath(args[1]);
        string? shotDir = args.Length == 3 ? Path.GetFullPath(args[2]) : null;
        if (!Directory.Exists(scratch)) throw new ArgumentException("Use an existing, dedicated test artifacts directory.");
        if (shotDir != null) Directory.CreateDirectory(shotDir);
        ChrixUiPreferences.SetLanguageSilent(ChrixUiLanguage.English);
        var builder = AppBuilder.Configure<TestApp>();
        if (shotDir != null) builder = builder.UseSkia();
        builder.UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = shotDir == null }).SetupWithoutStarting();
        AvaloniaSynchronizationContext.InstallIfNeeded();
        try
        {
            ScreenAndLaunch();
            using (var fixture = new Fixture(root, scratch, "all"))
            {
                FullFlow(fixture);
                AudioFlow(fixture);
                Fluent2I18nAndNewPagesFlow(fixture, shotDir);
            }
            using (var fixture = new Fixture(root, scratch, "none")) ReducedFlow(fixture);
            Console.WriteLine("PASS P5+F2: 11 Avalonia Headless pages, Fluent 2 themes, zh-CN/en-US live i18n, Guest Files, Shares/Ports/Grants, Budgets/Replay, pinned mutations, PTY, branch workflow, shared views, policy/display lifetimes, standalone sound switch and capability degradation (isolated Machine fake)");
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
    }

    static void ScreenAndLaunch()
    {
        var screen = new TerminalScreen();
        screen.Append("abc\r:\u001b[1C!\u001b]52;c;private".AsSpan());
        screen.Append("\u001b\\\r\nok".AsSpan());
        Check(screen.Render() == ":b!\nok", "split VT control sequences do not escape to host");
        screen.Resize(30, 7);
        screen.Append(new string('x', 4000));
        Check(screen.Render().Length <= 7 * 31, "bounded terminal display");
        var args = DesktopOptions.Parse(["--pipe", "p5-fixture", "--resident", "--tray"]);
        var startup = DaemonConnection.BuildStartInfo(args, "p5-fixture");
        Check(!startup.UseShellExecute && startup.CreateNoWindow && startup.ArgumentList.SequenceEqual(
            new[] { "daemon", "--pipe", "p5-fixture", "--resident" }), "resident launcher argument isolation");
        Check(DesktopOptions.Parse(["--idle-seconds", "7"]).IdleSeconds == 7 &&
            !DesktopOptions.Parse(["--no-autostart"]).AutoStart, "lifecycle choices");
    }

    static void FullFlow(Fixture fixture)
    {
        var policy = new Policy();
        var display = new Presenter();
        using var a = new PageHost(ChrixUiHostOptions.Standalone(fixture.Connect, display));
        using var b = new PageHost(ChrixUiHostOptions.Workspace(fixture.Connect, policy));
        var rpc = fixture.Observer;
        Wait(() => Contains(a, "ConnectionState", "events +"), "standalone negotiation");
        Wait(() => Contains(b, "ConnectionState", "events +"), "workspace negotiation");
        Check(a.Find<TabControl>("ManagementPages").Items.Count == 11, "all 11 pages hosted");

        a.Open(1);
        Wait(() => a.Find<ListBox>("ImageCatalog").Items.Count > 0, "image list from Machine API");
        a.Find<ListBox>("ImageCatalog").SelectedIndex = 0;
        a.Click("UseImage");
        Check(a.Find<ComboBox>("CreateImage").SelectedItem != null, "catalog selection feeds create wizard");
        a.Find<TextBox>("CreateName").Text = "ui-parent";
        a.Find<TextBox>("CreateCpus").Text = "1";
        a.Click("CreateMachine");
        Wait(() => Contains(a, "SelectedMachine", "ui-parent"), "machine created and selected");
        var parent = Identity(Await(rpc.CallAsync("machine.get", new { name = "ui-parent" })));
        Check(b.Find<ListBox>("MachineList").Items.Count == 0, "workspace starts with no ambient machine selection");
        _ = Await(rpc.CallAsync("machine.create", new { name = "ui-unrelated", cpus = 1 }));
        b.View.SetWorkspaceMachines([parent]);
        Wait(() => HasMachine(b, "ui-parent") && !HasMachine(b, "ui-unrelated"), "exact workspace mask");
        b.Find<CheckBox>("ShowAll").IsChecked = true;
        Wait(() => HasMachine(b, "ui-unrelated"), "explicit show all");
        b.Find<CheckBox>("ShowAll").IsChecked = false;
        Wait(() => !HasMachine(b, "ui-unrelated"), "narrow view restored");
        Select(b, "ui-parent");
        b.Open(7);
        Wait(() => b.Find<ListBox>("WorkspaceLocks").Items.Count == 1, "workspace displays projected lock metadata");
        b.Find<TextBox>("ConfigCpus").Text = "2";
        policy.Deny = true;
        b.Click("ApplyConfiguration");
        Wait(() => Contains(b, "OperationState", "did not authorize"), "denied workspace mutation");
        Check(ReadMachine(rpc, parent).GetProperty("cpus").GetInt32() == 1, "denial did not change machine");
        Check(policy.Last?.Machine == parent && policy.Last.Parameters.GetProperty("expectedId").GetString() == parent.InstanceId,
            "host and RPC use the same registered instance");
        policy.Deny = false;
        b.Click("ApplyConfiguration");
        Wait(() => Contains(a, "SelectedMachine", "2 vCPU"), "desktop reconciles workspace mutation");
        Check(policy.Guards >= 2, "guard called immediately before mutating RPC");
        b.Find<TextBox>("ConfigRam").Text = "640";
        _ = Await(rpc.CallAsync("machine.configure", new { parent.Name, expectedId = parent.InstanceId, cpus = 3 }));
        Wait(() => b.Find<TextBox>("ConfigCpus").Text == "3", "untouched settings follow the latest receipt");
        Check(b.Find<TextBox>("ConfigRam").Text == "640", "reconciliation preserves the active draft");
        var observed = ReadMachine(rpc, parent);
        b.Click("ApplyConfiguration");
        Wait(() => Contains(b, "OperationState", "State conflict"), "concurrent configure rejects the stale draft revision");
        var conflicted = ReadMachine(rpc, parent);
        string sentRevision = policy.Last?.Parameters.GetProperty("expectedRevision").GetString() ?? "none";
        Check(conflicted.GetProperty("cpus").GetInt32() == 3 && conflicted.GetProperty("ramMiB").GetInt32() == observed.GetProperty("ramMiB").GetInt32() &&
            conflicted.GetProperty("revision").GetString() == observed.GetProperty("revision").GetString() &&
            sentRevision != observed.GetProperty("revision").GetString(),
            $"stale draft rejected by loaded revision [sent={sentRevision[..Math.Min(8, sentRevision.Length)]} cur={observed.GetProperty("revision").GetString()?[..8]}]");
        b.Click("ApplyConfiguration");
        Wait(() => Contains(a, "SelectedMachine", "640 MiB"), "settings patch shared between clients after explicit rebase");
        Check(policy.Last?.Parameters.TryGetProperty("cpus", out _) == false && ReadMachine(rpc, parent).GetProperty("cpus").GetInt32() == 3,
            "an unrelated RAM patch cannot overwrite the other client's CPU change");

        a.Open(0);
        a.Click("StartMachine");
        Wait(() => Contains(b, "SelectedMachine", "Running"), "second view sees running parent");
        a.Open(2);
        a.Click("OpenTerminal");
        Wait(() => Contains(a, "TerminalState", "Guest PTY on ui-parent"), "real SDK control and raw pipes open PTY");
        a.Find<TextBox>("TerminalText").Text = "fixture-only";
        a.Click("SendTerminal");
        a.Click("CloseTerminal");
        Check(Contains(a, "TerminalState", "disconnected"), "terminal closes on action");
        a.Open(4);
        Wait(() => Contains(a, "StatsSummary", "retired user instructions: 0"), "counters use API sample");
        Wait(() => a.Find<ListBox>("ExecutionActivity").Items.Count > 0, "events query shows guest execution activity");
        a.Open(5);
        Wait(() => Contains(a, "EngineState", "Endpoint advertised"), "engine view");
        a.Open(6);
        Wait(() => Contains(a, "IsolatedState", "Endpoint advertised"), "isolated view");
        a.Open(8);
        Wait(() => Contains(a, "WaylandState", "Disabled"), "Wayland status page");
        a.Find<CheckBox>("DisplayEnabled").IsChecked = true;
        a.Click("ApplyDisplay");
        Wait(() => Contains(a, "WaylandState", "Waiting"), "negotiated display preferences");
        a.Click("AttachDisplay");
        Wait(() => a.Find<ContentControl>("LinuxApplicationsHost").Content is TextBlock, "injected P6 host content");
        Check(display.Attached == parent, "P6 presenter receives exact pinned identity");
        a.Open(0);
        Wait(() => display.Lease is { Disposed: true, Active: false }, "tab switch revokes display lease/focus");

        a.Click("StopMachine");
        Wait(() => Contains(a, "SelectedMachine", "Stopped"), "parent stops for cold capture");
        a.Open(3);
        a.Find<TextBox>("CheckpointTag").Text = "ui-base";
        a.Click("Checkpoint");
        Wait(() => a.Find<ListBox>("Checkpoints").Items.Any(i => i?.ToString()?.StartsWith("ui-base", StringComparison.Ordinal) == true), "named cold checkpoint");
        a.Find<TextBox>("BranchName").Text = "ui-child";
        a.Click("Fork");
        Wait(() => a.Find<ListBox>("BranchTree").Items.Any(i => i?.ToString()?.Contains("ui-child", StringComparison.Ordinal) == true), "fresh fork shows in branch tree");
        var tree = a.Find<ListBox>("BranchTree");
        tree.SelectedItem = tree.Items.Single(i => i?.ToString()?.Contains("ui-child", StringComparison.Ordinal) == true);
        a.Click("SwitchBranch");
        Wait(() => Contains(a, "SelectedMachine", "ui-child"), "branch switch selects registered child");
        Check(!HasMachine(b, "ui-child"), "fork does not implicitly extend an existing workspace binding");

        // Same-name replacement must not regain old selection or bound mutation rights.
        var other = Identity(Await(rpc.CallAsync("machine.get", new { name = "ui-unrelated" })));
        b.View.SetWorkspaceMachines([other]);
        Wait(() => HasMachine(b, "ui-unrelated"), "updated host binding");
        Select(b, "ui-unrelated");
        b.Open(7);
        b.Find<TextBox>("ConfigCpus").Text = "3";
        policy.Pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        b.Click("ApplyConfiguration");
        Wait(() => policy.Last?.Machine == other, "policy sees old instance");
        Check(policy.Last?.Parameters.GetProperty("expectedRevision").GetString() ==
            ReadMachine(rpc, other).GetProperty("revision").GetString(),
            "switching selection rebased the draft to the new machine's loaded revision");
        _ = Await(rpc.CallAsync("machine.delete", new { other.Name, expectedId = other.InstanceId }));
        var replacement = Identity(Await(rpc.CallAsync("machine.create", new { other.Name, cpus = 1 })));
        Check(replacement.InstanceId != other.InstanceId, "fixture replaced instance");
        policy.Pending.SetResult();
        Wait(() => !HasMachine(b, "ui-unrelated"), "same-name replacement excluded from workspace");
        Check(ReadMachine(rpc, replacement).GetProperty("cpus").GetInt32() == 1, "replacement not mutated");
        b.View.SetActive(false);
        Check(Contains(b, "ConnectionState", "Disconnected"), "hide detaches control connection");
    }

    static void ReducedFlow(Fixture fixture)
    {
        using var page = new PageHost(ChrixUiHostOptions.Workspace(fixture.Connect));
        var machine = Identity(Await(fixture.Observer.CallAsync("machine.create", new { name = "ui-minimal" })));
        page.View.SetWorkspaceMachines([machine]);
        Wait(() => Contains(page, "ConnectionState", "polling") && HasMachine(page, machine.Name), "capability-free polling");
        Check(!page.Find<Button>("CreateMachine").IsEnabled, "missing host policy is read-only");
        Select(page, machine.Name);
        page.Open(1);
        Wait(() => Contains(page, "ImageState", "unavailable"), "no synthetic image catalog");
        page.Open(2);
        Check(!page.Find<Button>("OpenTerminal").IsEnabled, "TTY capability gate");
        page.Open(7);
        Wait(() => Contains(page, "LockState", "read-only"), "missing lock authority shown in settings");
        page.Open(8);
        Wait(() => Contains(page, "WaylandState", "unavailable"), "missing Wayland backend clearly reported");
    }

    // Standalone-only sound switch: user-initiated playback, second explicit microphone opt-in
    // (off initially), run-generation binding, reclaim on page switch/hide/revoke, and a visible
    // unavailable notice. A fake presenter is used: no WASAPI call is made and no real microphone
    // is requested or accessed.
    static void AudioFlow(Fixture fixture)
    {
        var audio = new AudioPresenter();
        using (var page = new PageHost(ChrixUiHostOptions.Standalone(fixture.Connect, audio: audio)))
        {
            Wait(() => Contains(page, "ConnectionState", "events +"), "sound flow connection");
            var machine = Identity(Await(fixture.Observer.CallAsync("machine.create", new { name = "ui-sound", cpus = 1 })));
            Wait(() => HasMachine(page, "ui-sound"), "sound machine listed");
            Select(page, "ui-sound");
            page.Open(8);
            Wait(() => Contains(page, "AudioState", "Start the machine"), "sound needs a running machine");
            Check(!page.Find<CheckBox>("AudioPlayback").IsEnabled && !page.Find<CheckBox>("AudioMicrophone").IsEnabled,
                "sound switch disabled while the machine is stopped");
            page.Open(0);
            page.Click("StartMachine");
            Wait(() => Contains(page, "SelectedMachine", "Running"), "sound machine running");
            page.Open(8);
            Wait(() => page.Find<CheckBox>("AudioPlayback").IsEnabled, "sound switch enabled for a running machine");
            Check(page.Find<CheckBox>("AudioPlayback").IsChecked != true, "playback switch starts off");
            Check(page.Find<CheckBox>("AudioMicrophone").IsChecked != true && !page.Find<CheckBox>("AudioMicrophone").IsEnabled,
                "microphone opt-in starts off and locked");

            // Turning playback on reveals the second explicit opt-in but never checks it.
            page.Find<CheckBox>("AudioPlayback").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            Check(page.Find<CheckBox>("AudioMicrophone").IsEnabled && page.Find<CheckBox>("AudioMicrophone").IsChecked != true,
                "microphone requires its own explicit check");
            page.Find<CheckBox>("AudioMicrophone").IsChecked = true;
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "playback + microphone"), "sound attached with explicit microphone opt-in");
            Check(audio.Calls.Contains($"configure:{machine.InstanceId}:True:True"), "broker preference enabled with microphone");
            Check(audio.Calls.Contains($"attach:{machine.InstanceId}"), "lease attached to the exact selected instance");
            Check(audio.Attached is { RunId: "run-a", IsValid: true }, "lease bound to the current run");

            // Playback off clears the microphone opt-in immediately and disables sound.
            page.Find<CheckBox>("AudioPlayback").IsChecked = false;
            Dispatcher.UIThread.RunJobs();
            Check(page.Find<CheckBox>("AudioMicrophone").IsChecked != true, "playback off clears the microphone opt-in");
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "Sound is off"), "sound disabled");
            Check(audio.Attached is { Disposed: true } && !audio.Enabled && !audio.Capture, "disable released the lease and the preference");

            // Playback only: the microphone stays off without its own checkbox.
            page.Find<CheckBox>("AudioPlayback").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "playback only"), "playback-only lease");
            Check(audio.Enabled && !audio.Capture, "microphone stayed off without its own opt-in");

            // Broker revocation is reclaimed on the next refresh and both switches clear.
            audio.Revoke();
            page.Click("Refresh");
            Wait(() => Contains(page, "AudioState", "sound lease"), "revoked sound lease reported");
            Check(audio.Attached is { Disposed: true }, "revoked lease released");
            Check(page.Find<CheckBox>("AudioPlayback").IsChecked != true && page.Find<CheckBox>("AudioMicrophone").IsChecked != true,
                "revocation clears both switches");

            // A new run gets a fresh lease bound to that run's identity.
            audio.Run = "run-b";
            page.Find<CheckBox>("AudioPlayback").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "Sound attached"), "sound reattached after the run changed");
            Check(audio.Attached is { RunId: "run-b", IsValid: true }, "rebound to the new run");

            // An unavailable host device is visible to the user.
            audio.Available = false;
            audio.Detail = "no default WASAPI render endpoint";
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "unavailable"), "unavailable device shown");
            Check(Contains(page, "AudioState", "no default WASAPI render endpoint"), "unavailable reason shown");
            audio.Available = true;
            audio.Detail = null;
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "Sound attached"), "sound available again");

            // Switching page reclaims the lease and the switches.
            page.Open(0);
            Wait(() => audio.Attached is { Disposed: true }, "page switch released the sound lease");
            Check(page.Find<CheckBox>("AudioPlayback").IsChecked != true, "page switch clears the playback switch");

            // Hiding/disconnecting reclaims a newly attached lease again.
            page.Open(8);
            Wait(() => page.Find<CheckBox>("AudioPlayback").IsEnabled, "sound switch usable after returning");
            page.Find<CheckBox>("AudioPlayback").IsChecked = true;
            Dispatcher.UIThread.RunJobs();
            page.Click("ApplyAudio");
            Wait(() => Contains(page, "AudioState", "Sound attached"), "sound attached again");
            var before = audio.Attached;
            page.View.SetActive(false);
            Dispatcher.UIThread.RunJobs();
            Wait(() => before is { Disposed: true }, "hide/disconnect released the sound lease");
        }

        // The FuFuCode workspace host never receives the sound presenter: no switch, no bypass.
        int calls = audio.Calls.Count;
        using (var workspace = new PageHost(ChrixUiHostOptions.Workspace(fixture.Connect)))
        {
            Wait(() => Contains(workspace, "ConnectionState", "events +"), "workspace connection for sound check");
            var machine = Identity(Await(fixture.Observer.CallAsync("machine.get", new { name = "ui-sound" })));
            workspace.View.SetWorkspaceMachines([machine]);
            Wait(() => HasMachine(workspace, "ui-sound"), "workspace sees the machine");
            Select(workspace, "ui-sound");
            workspace.Open(8);
            Wait(() => Contains(workspace, "AudioState", "standalone"), "workspace explains sound needs the standalone app");
            Check(!workspace.Find<CheckBox>("AudioPlayback").IsEnabled && !workspace.Find<CheckBox>("AudioMicrophone").IsEnabled,
                "embedded host cannot enable sound");
        }
        Check(audio.Calls.Count == calls, "embedded host made no sound presenter calls");
    }

    static void Fluent2I18nAndNewPagesFlow(Fixture fixture, string? shotDir)
    {
        using var page = new PageHost(ChrixUiHostOptions.Standalone(fixture.Connect, audio: new AudioPresenter()));
        Wait(() => Contains(page, "ConnectionState", "events +"), "f2 connection");
        var demo = Identity(Await(fixture.Observer.CallAsync("machine.create", new { name = "chrix-dev", cpus = 4, ramMiB = 1024 })));
        _ = Await(fixture.Observer.CallAsync("machine.start", new { demo.Name, expectedId = demo.InstanceId }));
        Wait(() => HasMachine(page, "chrix-dev"), "f2 demo machine visible");
        Select(page, "chrix-dev");
        Dispatcher.UIThread.RunJobs();

        // Check new Guest Files page (index 9) & Shares/Ports/Grants page (index 10)
        page.Open(9);
        Wait(() => page.Find<ListBox>("FileEntries") != null, "files page rendered");
        page.Open(10);
        Wait(() => page.Find<ListBox>("SharesList") != null && page.Find<ListBox>("PortsList") != null, "grants page rendered");

        // Switch live to Simplified Chinese and verify real Chinese strings appear with zero raw keys.
        ChrixUiPreferences.Language = ChrixUiLanguage.Chinese;
        ChrixUiPreferences.Theme = ChrixThemeMode.Dark;
        Dispatcher.UIThread.RunJobs();
        Wait(() => Contains(page, "ConnectionState", "已连接"), "zh-CN connection label updated live");
        Check(UiStrings.T("nav.machines") == "机器总览", "zh-CN nav string");
        Check(!UiStrings.T("nav.files").Contains('.'), "no raw localization key");
        Check(!UiStrings.T("nav.grants").Contains('.'), "no raw localization key");

        if (shotDir != null)
        {
            void Shot(string file, int tab)
            {
                page.Open(tab);
                for (int i = 0; i < 6; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(40); }
                page.SaveScreenshot(Path.Combine(shotDir, file));
            }
            Shot("dark-zh-00-machines.png", 0);
            Shot("dark-zh-03-snapshots.png", 3);
            Shot("dark-zh-04-monitor.png", 4);
            Shot("dark-zh-07-settings.png", 7);
            Shot("dark-zh-09-files.png", 9);
            Shot("dark-zh-10-grants.png", 10);
            Shot("dark-zh-02-terminal.png", 2);
            Shot("dark-zh-05-docker.png", 5);
            Shot("dark-zh-08-linux.png", 8);

            ChrixUiPreferences.Theme = ChrixThemeMode.Light;
            Dispatcher.UIThread.RunJobs();
            Shot("light-zh-00-machines.png", 0);
            Shot("light-zh-07-settings.png", 7);

            ChrixUiPreferences.Language = ChrixUiLanguage.English;
            ChrixUiPreferences.Theme = ChrixThemeMode.Dark;
            Dispatcher.UIThread.RunJobs();
            Shot("dark-en-00-machines.png", 0);
        }

        // Restore English for any subsequent tests.
        ChrixUiPreferences.Language = ChrixUiLanguage.English;
        ChrixUiPreferences.Theme = ChrixThemeMode.Dark;
        Dispatcher.UIThread.RunJobs();
        Wait(() => Contains(page, "ConnectionState", "events +"), "en-US connection label restored");
    }

    static JsonElement ReadMachine(MachineClient rpc, ChrixMachineIdentity key) =>
        Await(rpc.CallAsync("machine.get", new { key.Name, expectedId = key.InstanceId }));
    static ChrixMachineIdentity Identity(JsonElement machine) => new(machine.GetProperty("name").GetString()!, machine.GetProperty("instanceId").GetString()!);
    static bool Contains(PageHost page, string name, string text) => page.Find<TextBlock>(name).Text?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
    static bool HasMachine(PageHost page, string name) => page.Find<ListBox>("MachineList").Items.Any(i => i?.ToString()?.StartsWith(name + " ", StringComparison.Ordinal) == true);
    static void Select(PageHost page, string name)
    {
        var list = page.Find<ListBox>("MachineList");
        list.SelectedItem = list.Items.Single(i => i?.ToString()?.StartsWith(name + " ", StringComparison.Ordinal) == true);
        Dispatcher.UIThread.RunJobs();
    }

    static void Check(bool condition, string assertion) { if (!condition) throw new InvalidOperationException(assertion); }
    static void Wait(Func<bool> condition, string assertion, int ms = 4500)
    {
        var watch = Stopwatch.StartNew();
        do
        {
            Dispatcher.UIThread.RunJobs();
            if (condition()) return;
            Thread.Sleep(8);
        } while (watch.ElapsedMilliseconds < ms);
        throw new TimeoutException(assertion);
    }
    static void Await(Task task) { Wait(() => task.IsCompleted, "fixture task timeout", 8000); task.GetAwaiter().GetResult(); }
    static T Await<T>(Task<T> task) { Await((Task)task); return task.GetAwaiter().GetResult(); }

    sealed class PageHost : IDisposable
    {
        readonly Window window;
        internal readonly ChrixManagementView View;
        internal PageHost(ChrixUiHostOptions options)
        {
            View = new(options);
            window = new() { Width = 1180, Height = 820, Content = View };
            window.Show();
            View.SetActive(true);
            Dispatcher.UIThread.RunJobs();
        }
        internal T Find<T>(string name) where T : Control => View.GetVisualDescendants().Concat(View.GetLogicalDescendants().OfType<Visual>())
            .OfType<T>().FirstOrDefault(c => c.Name == name) ?? throw new InvalidOperationException($"Missing {typeof(T).Name} {name}");
        internal void Open(int index) { Find<TabControl>("ManagementPages").SelectedIndex = index; Dispatcher.UIThread.RunJobs(); }
        internal void Click(string name)
        {
            var button = Find<Button>(name);
            Wait(() => button.IsEnabled, $"button disabled: {name}");
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Dispatcher.UIThread.RunJobs();
        }
        internal void SaveScreenshot(string path)
        {
            window.UpdateLayout();
            var size = new PixelSize(Math.Max(1, (int)window.Width), Math.Max(1, (int)window.Height));
            using var bitmap = new Avalonia.Media.Imaging.RenderTargetBitmap(size, new Vector(96, 96));
            bitmap.Render(window);
#pragma warning disable CS0618
            bitmap.Save(path);
#pragma warning restore CS0618
        }
        public void Dispose() { View.Dispose(); window.Close(); Dispatcher.UIThread.RunJobs(); }
    }

    sealed class Policy : IChrixWorkspacePolicy
    {
        internal bool Deny;
        internal int Guards;
        internal ChrixUiMutation? Last;
        internal TaskCompletionSource? Pending;
        public ValueTask<IReadOnlyList<ChrixLockState>> ReadLocksAsync(ChrixMachineIdentity? _, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<ChrixLockState>>([new("chrix.machine.cpus", "Bounded", "session", "1–4")]);
        public async ValueTask<Action> AuthorizeAsync(ChrixUiMutation mutation, CancellationToken cancellationToken)
        {
            Last = mutation;
            if (Pending is { } pending) await pending.Task.WaitAsync(cancellationToken);
            return () => { Guards++; if (Deny) throw new UnauthorizedAccessException("fixture denied"); };
        }
    }

    sealed class Presenter : IChrixWaylandPresenter
    {
        internal ChrixMachineIdentity? Attached;
        internal Attachment? Lease;
        public ValueTask<IChrixWaylandAttachment> AttachAsync(ChrixMachineIdentity machine, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Attached = machine;
            Lease = new();
            return ValueTask.FromResult<IChrixWaylandAttachment>(Lease);
        }
    }

    sealed class Attachment : IChrixWaylandAttachment
    {
        internal bool Disposed, Active;
        public Control View { get; } = new TextBlock { Text = "Synthetic compositor view" };
        public void SetActive(bool active) => Active = active;
        public void Dispose() => Disposed = true;
    }

    // Fake standalone-only sound presenter: records every call; never touches WASAPI or a microphone.
    sealed class AudioPresenter : IChrixAudioPresenter
    {
        internal bool Enabled, Capture, Available = true;
        internal string Run = "run-a";
        internal string? Detail;
        internal readonly List<string> Calls = [];
        internal AnnAttachment? Attached;

        ChrixAudioStatus Status()
        {
            bool live = Attached is { IsValid: true };
            return new(live, false, live && Available, live ? (uint)(Capture ? 3 : 1) : 0u, 0, 48000, 2);
        }

        public ValueTask<ChrixAudioStatus> StatusAsync(string instanceId, CancellationToken cancellationToken)
        {
            Calls.Add($"status:{instanceId}");
            return ValueTask.FromResult(Status());
        }

        public ValueTask<ChrixAudioStatus> ConfigureAsync(string instanceId, bool enabled, bool capture, CancellationToken cancellationToken)
        {
            Calls.Add($"configure:{instanceId}:{enabled}:{capture}");
            Enabled = enabled;
            Capture = enabled && capture;
            Attached?.LeaseEnded();
            return ValueTask.FromResult(Status());
        }

        public ValueTask<IChrixAudioAttachment> AttachAsync(string instanceId, CancellationToken cancellationToken)
        {
            Calls.Add($"attach:{instanceId}");
            Attached = new AnnAttachment(instanceId, Run) { Available = Available, Detail = Detail };
            return ValueTask.FromResult<IChrixAudioAttachment>(Attached);
        }

        internal void Revoke() => Attached?.LeaseEnded();
    }

    sealed class AnnAttachment(string instanceId, string runId) : IChrixAudioAttachment
    {
        internal bool Disposed, Ended;
        public string InstanceId { get; } = instanceId;
        public string RunId { get; } = runId;
        public bool Available { get; init; } = true;
        public string? Detail { get; init; }
        public bool IsValid => !Disposed && !Ended;
        internal void LeaseEnded() => Ended = true;
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }

    sealed class Fixture : IDisposable
    {
        readonly string pipe = "chrix-p5-headless-" + Guid.NewGuid().ToString("N");
        readonly string log;
        readonly Process server;
        internal readonly MachineClient Observer;
        internal Fixture(string root, string scratch, string capabilities)
        {
            log = Path.Combine(scratch, pipe + ".log");
            var start = new ProcessStartInfo("python") { WorkingDirectory = scratch, UseShellExecute = false, CreateNoWindow = true };
            foreach (var arg in new[] { "-E", "-s", "-B", "-u", Path.Combine(root, "tests/machine-v1/fake_server.py"),
                "--pipe", pipe, "--capabilities", capabilities, "--openrpc", Path.Combine(root, "api/machine-v1/openrpc.json"), "--log", log })
                start.ArgumentList.Add(arg);
            server = Process.Start(start) ?? throw new IOException("fake daemon did not start");
            try
            {
                using var time = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                Observer = Await(Connect(time.Token));
            }
            catch { Stop(); throw; }
        }
        internal Task<MachineClient> Connect(CancellationToken token) => MachineClient.ConnectAsync(pipe, token);
        public void Dispose() { try { Await(Observer.DisposeAsync().AsTask()); } finally { Stop(); } }
        void Stop()
        {
            if (!server.HasExited) { server.Kill(entireProcessTree: true); server.WaitForExit(2500); }
            server.Dispose();
            if (File.Exists(log))
            {
                var text = File.ReadAllText(log);
                Check(!text.Contains("SCHEMA VIOLATION", StringComparison.Ordinal) && !text.Contains("handler crashed", StringComparison.Ordinal), "fixture schema validation");
            }
        }
    }
}
