// SPDX-License-Identifier: GPL-2.0-or-later
extern alias ChrixBroker;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Chrix.Sdk;
using Chrix.Ui;
using Chrix.Wayland;
using DaemonServer = ChrixBroker::Chrix.Product.DaemonServer;
using GuestProgram = ChrixBroker::Chrix.Product.GuestProgram;
using LiveCli = ChrixBroker::Chrix.Product.LiveCli;
using Workspace = ChrixBroker::Chrix.Product.Workspace;

internal sealed class RealGuest
{
    readonly string artifacts = Path.Combine(AppContext.BaseDirectory, "evidence");
    readonly List<ChrixMachineIdentity> machines = [];
    readonly MachineClient client;
    readonly string daemonPipe;
    readonly CancellationToken cancellation;
    const string WaylandEnv = "export XDG_RUNTIME_DIR=/run/chrix-wayland WAYLAND_DISPLAY=chrix-wayland-0; unset WAYLAND_SOCKET DISPLAY; ";
    const string GuestProbe = "/tmp/chrix-g7-window.py", ProbeLog = "/run/chrix-g7-probe.log";
    // A solid region in the local test document proves page content reached the guest buffer.
    const int FirefoxMarker = 0xc923a7;
    const string FirefoxProfile = "/run/chrix-g7-firefox";

    RealGuest(MachineClient client, string daemonPipe, CancellationToken cancellation)
    {
        this.client = client;
        this.daemonPipe = daemonPipe;
        this.cancellation = cancellation;
        Directory.CreateDirectory(artifacts);
    }

    internal static int Run(string[] arguments)
    {
        if (arguments is not ["probe" or "apps" or "all"] && arguments is not ["apps", "foot" or "gtk3" or "xwayland-xterm" or "firefox"] &&
            arguments is not ["seccomp", { Length: > 0 }])
            throw new ArgumentException("usage: Chrix.Wayland.Tests --real-guest probe|apps [name]|all|seccomp <probe-elf>");
        if (arguments is ["seccomp", var probe] && !File.Exists(probe))
            throw new FileNotFoundException("The x86-64 seccomp regression ELF is missing.", probe);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(20));
        var run = RunAsync(arguments[0], arguments.ElementAtOrDefault(1), deadline.Token);
        while (!run.IsCompleted) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(5); }
        run.GetAwaiter().GetResult();
        return 0;
    }

    static async Task RunAsync(string mode, string? application, CancellationToken token)
    {
        string root = AppContext.BaseDirectory;
        foreach (string input in new[] { "assets/manifest.json", "chrix.dll", "worker/Chrix.Worker.exe", "x64/chrix-kernel.dll" })
            if (!File.Exists(Path.Combine(root, input))) throw new FileNotFoundException("Prepare the isolated G7 runtime before running the guest.", input);
        string daemonPipe = "chrix-g7-real-" + Guid.NewGuid().ToString("N");
        string home = Path.Combine(root, "guest-home-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(home);
        if (Path.GetFileNameWithoutExtension(Environment.ProcessPath) != "dotnet")
            throw new InvalidOperationException("Run the staged fixture as dotnet Chrix.Wayland.Tests.dll so native broker launches resolve chrix.dll.");
        foreach (string key in Environment.GetEnvironmentVariables().Keys.OfType<string>().Where(k => k.StartsWith("CHRIX_", StringComparison.OrdinalIgnoreCase)))
            if (key is not ("CHRIX_NO_WAYLAND_SECTION" or "CHRIX_TEST_REQUIRE_WAYLAND_SECTION"))
                Environment.SetEnvironmentVariable(key, null);
        foreach (var (key, relative) in new[] { ("CHRIX_ASSETS", "assets/manifest.json"), ("CHRIX_RUNTIME", "worker"),
            ("CHRIX_STAGE_ROOT", "stage"), ("TEMP", "tmp"), ("TMP", "tmp") })
            Environment.SetEnvironmentVariable(key, Path.Combine(root, relative));
        Environment.SetEnvironmentVariable("CHRIX_HOME", home);
        Environment.SetEnvironmentVariable("CHRIX_NO_AUTO_DEVDRIVE", "1");
        Environment.SetEnvironmentVariable("CHRIX_NO_WARM_POOL", "1");
        Console.WriteLine($"G7 fixture mode={mode} home={home}");
        // Serve the production daemon connections on an isolated endpoint. The test owns
        // this process and all of its clients, so it needs no external daemon lease.
        using var serverStop = new CancellationTokenSource();
        var server = Task.Run(() => DaemonServer.Serve(daemonPipe, 0, null, null, serverStop.Token));
        try
        {
            await using var client = await MachineClient.ConnectAsync(daemonPipe, token);
            client.RequireCapability("wayland");
            client.RequireCapability("liveFork");
            var test = new RealGuest(client, daemonPipe, token);
            try { await test.Scenario(mode, application); }
            finally { await test.StopMachines(); }
        }
        finally { await serverStop.CancelAsync(); await server; }
    }

    async Task Scenario(string mode, string? application)
    {
        int ram = (mode is "apps" or "all") && (application is null or "firefox") ? 1024 : 512;
        var parent = Add(await Call("machine.create", new { name = "g7-parent", arch = "amd64", live = true, ramMiB = ram, cpus = 1 }));
        await Configure(parent, true, true);
        Console.WriteLine($"START G7 amd64 live guest, 1 vCPU, {ram} MiB RAM");
        if (File.Exists(Path.Combine(AppContext.BaseDirectory, "decode-guest")))
        {
            Environment.SetEnvironmentVariable("CHRIX_DEV_CMDLINE", "chrix.x64-decode=1 chrix.x64-syscalls=1");
            await Task.Run(() => LiveCli.StartDetached(Workspace.Get(parent.Name, parent.InstanceId), null, cancellation), cancellation);
        }
        var started = await Call("machine.start", new { name = parent.Name, expectedId = parent.InstanceId });
        Check(started.GetProperty("state").ValueEquals("running"), "source live guest reached running state");
        Console.WriteLine("READY G7 source live guest");
        if (mode == "seccomp")
        {
            await SeccompRollback(parent, application!);
            return;
        }
        using var host = await Attach(parent);
        await Connected(parent, clipboard: true);
        await RunShell(parent, "test -S /run/chrix-wayland/chrix-wayland-0 && test -x /usr/local/lib/chrix/chrix-wayland-relay && grep -qw chrix.wayland=1 /proc/cmdline");
        Console.WriteLine("PASS G7 production relay on guest AF_VSOCK 4044 with clipboard negotiation");
        if (mode != "apps") await Restore(parent, host);
        if (mode != "probe") await Applications(parent, host, application);
    }

    async Task SeccompRollback(ChrixMachineIdentity machine, string probePath)
    {
        const string guest = "/tmp/chrix-g7-seccomp-rollback", receipt = "/run/chrix-g7-seccomp-rollback.log";
        await Upload(machine, guest, await File.ReadAllBytesAsync(probePath, cancellation));
        await RunShell(machine, $"chmod 700 {guest} && {{ {guest}; printf 'rc=%s\\n' \"$?\"; }} >{receipt} 2>&1");
        string result = await Download(machine, receipt);
        await File.WriteAllTextAsync(Path.Combine(artifacts, "seccomp-rollback.log"), result, cancellation);
        Console.WriteLine(result.Trim());
        Check(result.TrimEnd().EndsWith("\nrc=0", StringComparison.Ordinal), "x86-64 Linux seccomp rollback ABI");
    }

    async Task Restore(ChrixMachineIdentity parent, PresenterWindow host)
    {
        await Upload(parent, GuestProbe, await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "guest-window.py"), cancellation));
        try
        {
            await RunShell(parent, WaylandEnv + $"command -v setsid >/dev/null && test -s {GuestProbe} && " +
                $"{{ setsid /usr/bin/python3 -u -B {GuestProbe} </dev/null >{ProbeLog} 2>&1 & pid=$!; " +
                "echo $pid >/run/chrix-g7-probe.pid; sleep 1; kill -0 $pid; }");
            var before = await host.Screenshot("G7 Linux probe 1", Path.Combine(artifacts, "guest-probe-before.png"));
            Check(FirstPixel(before).AsSpan().SequenceEqual(new byte[] { 0x65, 0xaa, 0x16, 0xff }), "initial screenshot uses the expected Linux buffer");
            string state = await ReadWhen(parent, "/run/chrix-g7-window.state", value => value.TrimEnd().EndsWith(" 1", StringComparison.Ordinal));
            var point = host.Focus(before);
            host.Window.KeyPressQwerty(PhysicalKey.F5, RawInputModifiers.None);
            host.Window.KeyReleaseQwerty(PhysicalKey.F5, RawInputModifiers.None);
            host.Window.MouseDown(point, MouseButton.Left, RawInputModifiers.None);
            host.Window.MouseUp(point, MouseButton.Left, RawInputModifiers.LeftMouseButton);
            await ReadWhen(parent, "/run/chrix-g7-window.input", value => value.Contains("1 8 3 63 1", StringComparison.Ordinal) &&
                value.Contains("1 9 3 272 1", StringComparison.Ordinal));
            await ReadWhen(parent, "/run/chrix-g7-window.selection", value => value == "1");
            var clipboard = host.Window.Clipboard ?? throw new InvalidOperationException("Headless clipboard missing");
            host.Click("Copy guest text");
            long due = Environment.TickCount64 + 8000;
            while (await clipboard.TryGetTextAsync() != "G7 客体文本")
            {
                Check(Environment.TickCount64 < due, "Linux clipboard did not reach the host");
                await Task.Delay(25, cancellation);
            }
            await clipboard.SetTextAsync("G7 宿主文本");
            host.Click("Paste host text");
            await ReadWhen(parent, "/run/chrix-g7-window.paste", value => value == "G7 宿主文本");
            string parentPid = state.Split(' ')[0];
            Console.WriteLine($"PASS G7 Linux shared pixels, focused keys and pointer, and two-way UTF-8 clipboard over guest FDs; guest process {state.Trim()}");

            var checkpoint = await Call("snapshot.checkpoint", new { name = parent.Name, expectedId = parent.InstanceId, tag = "gui", kind = "live" });
            Check(checkpoint.GetProperty("kind").ValueEquals("live"), "checkpoint contains the live worker");
            Check(ReferenceEquals(before, await host.Find("G7 Linux probe 1")), "parent retains its window across checkpoint");
            await Reconnect("snapshot.restore", "g7-restored", parentPid, new { name = parent.Name, expectedId = parent.InstanceId, tag = "gui", target = "g7-restored" });
            await Reconnect("snapshot.fork", "g7-forked", parentPid, new { name = parent.Name, expectedId = parent.InstanceId, kind = "live", target = "g7-forked" });
            Check(ReferenceEquals(before, await host.Find("G7 Linux probe 1")) &&
                (await ReadWhen(parent, "/run/chrix-g7-window.state", x => x == state)) == state,
                "parent display and process remain independent after restore and fork");
            File.WriteAllText(Path.Combine(artifacts, "restore.json"), JsonSerializer.Serialize(new { parent, state = state.Trim(), machines }));
            Console.WriteLine("PASS G7 real live checkpoint, restore and fork, child display reauthorization and changed shared pixels");
        }
        catch
        {
            await SaveGuestLog(parent, ProbeLog, "guest-probe.log");
            await SaveGuestLog(parent, "/run/chrix-g7-probe.pid", "guest-probe.pid");
            await SaveGuestLog(parent, "/run/chrix-g7-window.state", "guest-window.state");
            try
            {
                await RunShell(parent, "pid=$(cat /run/chrix-g7-probe.pid); ls -l /proc/$pid/exe /proc/$pid/fd /tmp/chrix-g7-window.py /run/chrix-g7-probe.log >/run/chrix-g7-diagnostic 2>&1 || :; /usr/bin/python3 -V >>/run/chrix-g7-diagnostic 2>&1 || :");
                await SaveGuestLog(parent, "/run/chrix-g7-diagnostic", "guest-diagnostic.log");
                Console.WriteLine("SOURCE DISPLAY " + (await Call("wayland.status", new { name = parent.Name, expectedId = parent.InstanceId })).GetRawText());
            }
            catch (Exception e) when (e is ChrixRpcException or OperationCanceledException or IOException) { Console.Error.WriteLine(e.Message); }
            throw;
        }
    }

    static byte[] FirstPixel(GuestSurface surface)
    {
        using var scene = surface.Window.AcquireScene() ?? throw new InvalidOperationException("Missing probe buffer");
        bool shared = scene.Layers[0].Pixels.IsShared;
        if (Environment.GetEnvironmentVariable("CHRIX_NO_WAYLAND_SECTION") == "1")
            Check(!shared && GuestSurface.SectionDraws == 0, "forced copy path unexpectedly used a Section");
        if (Environment.GetEnvironmentVariable("CHRIX_TEST_REQUIRE_WAYLAND_SECTION") == "1")
            Check(shared && GuestSurface.SectionDraws > 0, "probe required a real Section view and Skia draw");
        Console.WriteLine($"G7 probe shared={shared} sectionDraws={GuestSurface.SectionDraws}");
        var row = new byte[scene.Layers[0].PixelWidth * 4];
        scene.Layers[0].ReadRow(0, row);
        return row[..4];
    }

    async Task Reconnect(string method, string expectedName, string originalPid, object call)
    {
        var child = Add(await Call(method, call));
        Check(child.Name == expectedName, "live child identity matches the scenario");
        using var isolated = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            using var forbidden = await new WaylandPresentationPresenter().AttachAsync(child, isolated.Token);
            throw new InvalidOperationException("child inherited display authority");
        }
        catch (UnauthorizedAccessException) { }
        await Configure(child, true, false);
        bool workspace = method == "snapshot.restore";
        using var view = await Attach(child, workspace);
        await Connected(child, clipboard: false);
        var newWindow = await view.Screenshot("G7 Linux probe 2", Path.Combine(artifacts, child.Name + ".png"));
        Check(FirstPixel(newWindow).AsSpan().SequenceEqual(new byte[] { 0xde, 0x38, 0x18, 0xff }), "restored guest has new pixels from its own buffer");
        string state = await ReadWhen(child, "/run/chrix-g7-window.state", value => value.TrimEnd() == originalPid + " 2");
        Console.WriteLine($"PASS {method} new window in {(workspace ? "workspace" : "standalone")} host, guest process {state.Trim()}");
        if (workspace)
        {
            view.Hide();
            await WaitFor(async () => (await Call("wayland.status", new { name = child.Name, expectedId = child.InstanceId }))
                .GetProperty("state").ValueEquals("waiting"), "workspace hide retires the broker lease", cancellation);
            Console.WriteLine("PASS G7 workspace page hide released its real 4044 display lease");
        }
        await Call("machine.stop", new { name = child.Name, expectedId = child.InstanceId });
    }

    async Task Applications(ChrixMachineIdentity parent, PresenterWindow view, string? application)
    {
        var failures = new List<string>();
        var cases = new (string Name, string Title, string Dependency, string Command)[]
        {
            ("foot", "G7 foot", "foot", "foot -o tweak.max-shm-pool-size-mb=64 --title='G7 foot' /bin/sh -c 'printf \"G7 foot through Chrix Wayland\\n\"; exec /bin/sh'"),
            ("gtk3", "GTK+ Code Demos|GTK Demo|GTK Code Demos|Application Class", "gtk3-demo", "GDK_BACKEND=wayland gtk3-demo"),
            ("xwayland-xterm", "Xwayland on :", "Xwayland xauth xterm", "/usr/local/lib/chrix/wayland-xterm --restart-on-relay-loss"),
            ("firefox", "G7 Firefox", "firefox", $"MOZ_ENABLE_WAYLAND=1 GDK_BACKEND=wayland LIBGL_ALWAYS_SOFTWARE=1 MOZ_CRASHREPORTER_DISABLE=1 firefox --no-remote --profile {FirefoxProfile} file://{FirefoxProfile}/index.html"),
        };
        string dataHome = "";
        if (application is null or "gtk3" or "firefox")
        {
            var cache = Path.Combine(AppContext.BaseDirectory, "mime.cache");
            if (File.Exists(cache))
            {
                await RunShell(parent, "mkdir -p /run/chrix-g7-data/mime");
                await Upload(parent, "/run/chrix-g7-data/mime/mime.cache", await File.ReadAllBytesAsync(cache, cancellation));
                dataHome = "export XDG_DATA_HOME=/run/chrix-g7-data; ";
            }
            else
                await RunShell(parent, "test -s /usr/share/mime/mime.cache || { update-mime-database /usr/share/mime && test -s /usr/share/mime/mime.cache; }", seconds: 60);
        }
        var diagnostic = Path.Combine(AppContext.BaseDirectory, "diagnose-gtk.py");
        var tracer = Path.Combine(AppContext.BaseDirectory, "trace-sigill.so");
        bool traceFaults = File.Exists(tracer);
        if (traceFaults) await Upload(parent, "/tmp/trace-sigill.so", await File.ReadAllBytesAsync(tracer, cancellation));
        if (File.Exists(diagnostic))
        {
            await Upload(parent, "/tmp/diagnose-gtk.py", await File.ReadAllBytesAsync(diagnostic, cancellation));
            try
            {
                await RunShell(parent, WaylandEnv + dataHome + "export LANG=C.UTF-8 LC_ALL=C.UTF-8 G_MESSAGES_DEBUG=all GDK_PIXBUF_MODULE_FILE=/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache; { /usr/bin/python3 -u -B /tmp/diagnose-gtk.py; echo rc=$?; } >/run/chrix-g7-gtk-diagnostic 2>&1");
            }
            finally { await SaveGuestLog(parent, "/run/chrix-g7-gtk-diagnostic", "gtk-diagnostic.log"); }
        }
        if (application is null or "firefox")
        {
            string html = "<!doctype html><meta charset=utf-8><title>G7 Firefox</title>" +
                $"<main style=\"font:28px sans-serif;color:white;background:#{FirefoxMarker:x6};margin:0;padding:18px\">Firefox through Chrix Wayland</main>";
            await RunShell(parent, $"mkdir -p {FirefoxProfile}; printf '%s' '{html}' >{FirefoxProfile}/index.html; " +
                "printf '%s\\n' 'user_pref(\"gfx.webrender.software\", true);' 'user_pref(\"layers.acceleration.disabled\", true);' " +
                "'user_pref(\"browser.shell.checkDefaultBrowser\", false);' 'user_pref(\"browser.aboutwelcome.enabled\", false);' " +
                "'user_pref(\"termsofuse.bypassNotification\", true);' 'user_pref(\"startup.homepage_welcome_url\", \"about:blank\");' " +
                $"'user_pref(\"startup.homepage_welcome_url.additional\", \"about:blank\");' >{FirefoxProfile}/user.js");
        }
        foreach (var app in cases.Where(app => application == null || app.Name == application))
        {
            string log = $"/root/chrix-g7-{app.Name}.log";
            try
            {
                await RunShell(parent, $"for tool in {app.Dependency}; do command -v \"$tool\" >/dev/null || exit 127; done");
                string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(WaylandEnv + dataHome +
                    "export LANG=C.UTF-8 LC_ALL=C.UTF-8 WAYLAND_DEBUG=1 G_MESSAGES_DEBUG=all GDK_PIXBUF_MODULE_FILE=/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache; " +
                    (app.Name == "firefox" && File.Exists(Path.Combine(AppContext.BaseDirectory, "decode-guest")) ? "export MOZ_SANDBOX_LOGGING=1 MOZ_LOG=timestamp,SyncIPC:4; unset WAYLAND_DEBUG; " : "") +
                    (app.Name == "firefox" && traceFaults ? "LD_PRELOAD=/tmp/trace-sigill.so " : "") +
                    app.Command + "; rc=$?; printf '\\nGUI process exited with status %s\\n' \"$rc\"; exit \"$rc\""));
                Console.WriteLine("START G7 " + app.Name);
                await RunShell(parent, $"printf %s {encoded} | base64 -d > /run/chrix-g7-launch; setsid /bin/sh /run/chrix-g7-launch </dev/null >{log} 2>&1 & pid=$!; echo $pid >{log}.pid; sleep 1; kill -0 $pid");
                bool firefox = app.Name == "firefox";
                if (firefox) await view.Screenshot("Mozilla Firefox", Path.Combine(artifacts, "firefox-startup.png"), timeoutSeconds: 100);
                var frame = await view.Screenshot(app.Title, Path.Combine(artifacts, app.Name + ".png"),
                    firefox ? HasFirefoxPagePixels : HasContentPixels, timeoutSeconds: firefox ? 70 : 45);
                if (firefox) await VerifyFirefoxContentSandbox(parent);
                if (app.Name == "xwayland-xterm") await RestoreXterm(parent, frame, view);
                Console.WriteLine($"PASS G7 {app.Name}: {frame.Window.Title}");
            }
            catch (Exception e) when (e is IOException or TimeoutException or ChrixRpcException or InvalidOperationException)
            {
                failures.Add(app.Name + ": " + e.Message);
                Console.WriteLine("FAIL G7 " + failures[^1]);
                if (app.Name == "firefox")
                {
                    try { await view.Screenshot("Mozilla Firefox", Path.Combine(artifacts, "firefox-failure.png"), timeoutSeconds: 2); }
                    catch (Exception screenshotError) when (screenshotError is TimeoutException or InvalidOperationException) { }
                }
                try
                {
                    await RunShell(parent, $"pid=$(cat {log}.pid 2>/dev/null); if [ -r /proc/$pid/status ] && [ -n \"$pid\" ]; then grep -E '^(Name|State|PPid|Threads|SigPnd|Seccomp):' /proc/$pid/status; test ! -r /proc/$pid/wchan || cat /proc/$pid/wchan; else echo 'process exited'; fi >>{log}; :");
                }
                catch (Exception diagnosticError) when (diagnosticError is IOException or ChrixRpcException or InvalidOperationException)
                { Console.WriteLine("Guest diagnostic: " + diagnosticError.Message); }
            }
            finally { await SaveGuestLog(parent, log, app.Name + ".log"); }
        }
        Check(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    async Task RestoreXterm(ChrixMachineIdentity parent, GuestSurface before, PresenterWindow view)
    {
        const string receipt = "/run/chrix-g7-xterm-processes";
        const string title = "Xwayland on :";
        async Task<string> Processes(ChrixMachineIdentity machine)
        {
            await RunShell(machine, $"pgrep -xo Xwayland >{receipt} && pgrep -xo xterm >>{receipt}");
            return await Download(machine, receipt);
        }
        var previous = await Processes(parent);
        Console.WriteLine("CHECKPOINT G7 running XWayland and xterm");
        long started = Environment.TickCount64;
        var checkpoint = await Call("snapshot.checkpoint", new { name = parent.Name, expectedId = parent.InstanceId, tag = "xterm", kind = "live" });
        Check(checkpoint.GetProperty("kind").ValueEquals("live"), "xterm checkpoint is live");
        long captureMs = Environment.TickCount64 - started;
        var afterCapture = await Processes(parent);
        Console.WriteLine($"RESTORE G7 checkpoint to the xterm child, capture {captureMs} ms");
        var child = Add(await Call("snapshot.restore", new { name = parent.Name, expectedId = parent.InstanceId, tag = "xterm", target = "g7-xterm-restored" }));
        Console.WriteLine("READY G7 xterm child");
        try
        {
            await Configure(child, true, false);
            using var restored = await Attach(child, embedded: true);
            await Connected(child, clipboard: false);
            await restored.Screenshot(title, Path.Combine(artifacts, "xwayland-xterm-restored.png"), HasContentPixels);
            var current = await Processes(child);
            var sourceAfter = await Processes(parent);
            bool sameWindow = ReferenceEquals(before, await view.Find(title, HasContentPixels));
            await File.WriteAllTextAsync(Path.Combine(artifacts, "xterm-restore.json"),
                JsonSerializer.Serialize(new { parent, child, previous = previous.Trim(), current = current.Trim(),
                    captureMs, afterCapture = afterCapture.Trim(), sourceAfter = sourceAfter.Trim(), sameWindow }), cancellation);
            Check(previous != current, "restored XWayland and xterm must have a new process pair");
            Check(previous == afterCapture, "parent XWayland or xterm restarted during checkpoint");
            Check(previous == sourceAfter, "parent XWayland or xterm restarted during child restore");
            Check(sameWindow, "parent's original XWayland window was replaced");
            Console.WriteLine("PASS G7 opt-in XWayland and xterm relaunch after live restore");
        }
        finally
        {
            await SaveGuestLog(child, "/root/chrix-g7-xwayland-xterm.log", "xwayland-xterm-restored.log");
            await Call("machine.stop", new { name = child.Name, expectedId = child.InstanceId });
        }
    }

    async Task VerifyFirefoxContentSandbox(ChrixMachineIdentity machine)
    {
        const string receipt = FirefoxProfile + "/content-sandbox";
        await RunShell(machine, "ps -eo pid=,comm= | awk '$2 == \"Web\" && $3 == \"Content\" || $2 == \"Isolated\" && $3 == \"Web\" { print $1 }' | " +
            "while read -r pid; do if awk '$1 == \"Seccomp:\" && $2 == 2 { active = 1 } END { exit !active }' /proc/$pid/status; then " +
            "printf 'PID %s\\n' \"$pid\"; grep -E '^(Name|Seccomp|Seccomp_filters):' /proc/$pid/status; fi; done >" + receipt + " && test -s " + receipt);
        await File.WriteAllTextAsync(Path.Combine(artifacts, "firefox-content-sandbox.log"), await Download(machine, receipt), cancellation);
        Console.WriteLine("PASS G7 Firefox local HTML marker and content process with seccomp mode 2");
    }

    static bool HasFirefoxPagePixels(WaylandScene scene)
    {
        foreach (var layer in scene.Layers)
        {
            byte[] row = new byte[layer.PixelWidth * 4];
            int matches = 0;
            for (int y = 0; y < layer.PixelHeight; y += 6)
            {
                layer.ReadRow(y, row);
                for (int x = 0; x < row.Length; x += 24)
                {
                    int color = row[x] | row[x + 1] << 8 | row[x + 2] << 16;
                    if (color == FirefoxMarker && ++matches == 32) return true;
                }
            }
        }
        return false;
    }

    static bool HasContentPixels(WaylandScene scene)
    {
        // The root application content must have actual contrast, rather than only
        // an initial empty buffer, compositor background or host window decoration.
        var layer = scene.Layers[0];
        foreach (var candidate in scene.Layers)
            if (candidate.PixelWidth * candidate.PixelHeight > layer.PixelWidth * layer.PixelHeight) layer = candidate;
        byte[] row = new byte[layer.PixelWidth * 4];
        int bright = 0, dark = 0;
        for (int y = 0; y < layer.PixelHeight; y += 4)
        {
            layer.ReadRow(y, row);
            for (int x = 0; x < row.Length; x += 8)
            {
                int luminance = row[x] + row[x + 1] + row[x + 2];
                if (luminance > 480) bright++;
                if (luminance < 220) dark++;
            }
        }
        return bright > 12 && dark > 12;
    }

    ChrixMachineIdentity Add(JsonElement machine)
    {
        var identity = new ChrixMachineIdentity(machine.GetProperty("name").GetString()!, machine.GetProperty("instanceId").GetString()!);
        machines.Add(identity);
        return identity;
    }
    Task<JsonElement> Call(string method, object parameters) => client.CallAsync(method, parameters, cancellation);
    Task<JsonElement> Configure(ChrixMachineIdentity m, bool enabled, bool clipboard) => Call("wayland.configure",
        new { name = m.Name, expectedId = m.InstanceId, enabled, clipboardText = clipboard });
    async Task Connected(ChrixMachineIdentity m, bool clipboard)
    {
        long end = Environment.TickCount64 + 20000;
        while (Environment.TickCount64 < end)
        {
            var status = await Call("wayland.status", new { name = m.Name, expectedId = m.InstanceId });
            if (status.GetProperty("state").ValueEquals("connected"))
            {
                var features = status.GetProperty("features").EnumerateArray().Select(e => e.GetString()).ToArray();
                Check(features.Contains("softwareShm") && features.Contains("clipboardText") == clipboard, "expected negotiated Wayland features");
                return;
            }
            await Task.Delay(150, cancellation);
        }
        throw new TimeoutException("guest relay did not negotiate for " + m.Name);
    }

    async Task RunShell(ChrixMachineIdentity m, string command, int seconds = 15)
    {
        // The fixture's bounded setup commands use the broker's argv operation directly.
        // The Machine connection remains responsible for identity, policy and snapshots.
        var request = GuestProgram.Pack("/bin/sh", ["-c", command], "/root", [], seconds);
        var reply = await Task.Run(() => Workspace.Call(m.Name, request, cancellation, m.InstanceId), cancellation);
        if (reply.Exit != 0)
        {
            var (_, error) = GuestProgram.Split(reply);
            throw new InvalidOperationException($"guest shell exited {reply.Exit}: {Encoding.UTF8.GetString(error).Trim()}");
        }
    }
    async Task Upload(ChrixMachineIdentity m, string path, byte[] data)
    {
        var (id, raw) = await client.OpenStreamAsync("upload", cancellation);
        Task<JsonElement> copy = Call("fs.write", new { name = m.Name, expectedId = m.InstanceId, path, streamId = id, expectedBytes = data.Length });
        await using (raw) { await raw.WriteAsync(data, cancellation); }
        Check((await copy).GetProperty("bytesWritten").GetInt32() == data.Length, "guest probe upload completed");
    }
    async Task<string> Download(ChrixMachineIdentity m, string path, int length = 16384)
    {
        var (id, raw) = await client.OpenStreamAsync("download", cancellation);
        await using var stream = raw;
        using var buffer = new MemoryStream();
        var copy = Call("fs.read", new { name = m.Name, expectedId = m.InstanceId, path, streamId = id, lengthBytes = length });
        var read = stream.CopyToAsync(buffer, cancellation);
        await copy;
        await read;
        return Encoding.UTF8.GetString(buffer.ToArray());
    }
    async Task<string> ReadWhen(ChrixMachineIdentity m, string path, Func<string, bool> check)
    {
        long end = Environment.TickCount64 + 12000;
        while (Environment.TickCount64 < end)
        {
            try { string value = await Download(m, path); if (check(value)) return value; }
            catch (ChrixRpcException) { }
            await Task.Delay(150, cancellation);
        }
        throw new TimeoutException($"guest receipt not ready: {m.Name} {path}");
    }
    async Task SaveGuestLog(ChrixMachineIdentity m, string guest, string local)
    {
        try { await File.WriteAllTextAsync(Path.Combine(artifacts, local), await Download(m, guest, length: 131072), cancellation); }
        catch (Exception e) when (e is IOException or ChrixRpcException or OperationCanceledException) { }
    }
    async Task StopMachines()
    {
        foreach (var m in machines.AsEnumerable().Reverse())
        {
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            try
            {
                await client.CallAsync("machine.stop", new { name = m.Name, expectedId = m.InstanceId }, stop.Token);
                await client.CallAsync("machine.delete", new { name = m.Name, expectedId = m.InstanceId }, stop.Token);
            }
            catch (Exception e) when (e is IOException or ChrixRpcException or OperationCanceledException)
            { Console.Error.WriteLine($"cleanup {m.Name}: {e.Message}"); }
        }
    }
    async Task<PresenterWindow> Attach(ChrixMachineIdentity machine, bool embedded = false)
    {
        Task<MachineClient> Connect(CancellationToken token) => MachineClient.ConnectAsync(daemonPipe, token);
        WaylandWorkspaceHost? workspace = embedded ? new(Connect, new WorkspacePolicy(), key => key == machine) : null;
        workspace?.SetMachines([machine]);
        var view = workspace?.View ?? new ChrixManagementView(ChrixUiHostOptions.Standalone(Connect, new WaylandPresentationPresenter()));
        var window = new PresenterWindow((ChrixManagementView)view, workspace, cancellation);
        try
        {
            await window.Attach(machine);
            return window;
        }
        catch { window.Dispose(); throw; }
    }

    sealed class WorkspacePolicy : IChrixWorkspacePolicy
    {
        public ValueTask<IReadOnlyList<ChrixLockState>> ReadLocksAsync(ChrixMachineIdentity? machine, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<ChrixLockState>>([]);
        public ValueTask<Action> AuthorizeAsync(ChrixUiMutation mutation, CancellationToken cancellationToken) =>
            ValueTask.FromException<Action>(new UnauthorizedAccessException());
    }

    static async Task WaitFor(Func<Task<bool>> ready, string description, CancellationToken cancellation)
    {
        long due = Environment.TickCount64 + 15000;
        while (!await ready())
        {
            if (Environment.TickCount64 >= due) throw new TimeoutException(description);
            await Task.Delay(50, cancellation);
        }
    }

    sealed class PresenterWindow : IDisposable
    {
        readonly ChrixManagementView view;
        readonly WaylandWorkspaceHost? workspace;
        readonly CancellationToken cancellation;
        Control? presentation;
        internal Window Window { get; }
        TabControl Tabs => presentation!.GetVisualDescendants().OfType<TabControl>().Single();
        T? FindControl<T>(string name) where T : Control => view.GetVisualDescendants().OfType<T>().SingleOrDefault(c => c.Name == name);
        internal PresenterWindow(ChrixManagementView view, WaylandWorkspaceHost? workspace, CancellationToken cancellation)
        {
            this.view = view;
            this.workspace = workspace;
            this.cancellation = cancellation;
            Window = new Window { Width = 1320, Height = 900, Content = view };
            Window.Show();
            Window.Activate();
            if (workspace != null) workspace.Show(); else view.SetActive(true);
        }
        internal async Task Attach(ChrixMachineIdentity machine)
        {
            var list = FindControl<ListBox>("MachineList") ?? throw new InvalidOperationException("missing machine list");
            object? selected = null;
            await WaitFor(() => Task.FromResult((selected = list.Items.SingleOrDefault(row =>
                row?.ToString()?.StartsWith(machine.Name + "  •  ", StringComparison.Ordinal) == true)) != null),
                $"machine {machine.Name} missing from host inventory", cancellation);
            list.SelectedItem = selected;
            var pages = FindControl<TabControl>("ManagementPages") ?? throw new InvalidOperationException("missing management pages");
            pages.SelectedItem = pages.Items.OfType<TabItem>().Single(tab => Equals(tab.Header, "Linux"));
            var attach = await ButtonWhenReady("AttachDisplay");
            Invoke(attach);
            var slot = FindControl<ContentControl>("LinuxApplicationsHost") ?? throw new InvalidOperationException("missing presentation slot");
            await WaitFor(() => Task.FromResult((presentation = slot.Content as Control) != null),
                "host did not attach the production presenter", cancellation);
        }
        async Task<Button> ButtonWhenReady(string name)
        {
            Button? button = null;
            await WaitFor(() => Task.FromResult((button = FindControl<Button>(name))?.IsEnabled == true), name + " is unavailable", cancellation);
            return button!;
        }
        internal async Task<GuestSurface> Find(string title, Func<WaylandScene, bool>? painted = null, int timeoutSeconds = 45)
        {
            long end = Environment.TickCount64 + timeoutSeconds * 1000;
            while (Environment.TickCount64 < end)
            {
                Check(ReferenceEquals(FindControl<ContentControl>("LinuxApplicationsHost")?.Content, presentation),
                    "presentation lease ended while waiting for " + title);
                foreach (var tab in Tabs.Items.OfType<TabItem>())
                {
                    if (tab.Content is not GuestSurface guest || !title.Split('|').Any(t => guest.Window.Title.Contains(t, StringComparison.OrdinalIgnoreCase))) continue;
                    using var scene = guest.Window.AcquireScene();
                    if (scene is { Width: > 0, Height: > 0 } && (painted == null || painted(scene))) return guest;
                }
                await Task.Delay(50, cancellation);
            }
            throw new TimeoutException("no painted guest window matched " + title + "; observed " + string.Join(", ", Tabs.Items.OfType<TabItem>().Select(t => t.Header)));
        }
        internal async Task<GuestSurface> Screenshot(string title, string path, Func<WaylandScene, bool>? painted = null, int timeoutSeconds = 45)
        {
            var guest = await Find(title, painted, timeoutSeconds);
            Tabs.SelectedItem = Tabs.Items.OfType<TabItem>().Single(t => ReferenceEquals(t.Content, guest));
            await Task.Delay(200, cancellation);
            using var image = Window.CaptureRenderedFrame() ?? throw new InvalidOperationException("Headless did not render a screenshot");
            image.Save(path, new PngBitmapEncoderOptions());
            Check(new FileInfo(path).Length > 1024, "screenshot has a rendered frame");
            Console.WriteLine($"SCREENSHOT {Path.GetFileName(path)} {guest.Window.Title}");
            return guest;
        }
        internal Point Focus(GuestSurface guest)
        {
            Check(ReferenceEquals(Tabs.SelectedContent, guest) && guest.Focus(), "visible guest surface gets keyboard focus");
            return guest.TranslatePoint(new Point(guest.Bounds.Width / 2, guest.Bounds.Height / 2), Window) ?? throw new InvalidOperationException("missing guest position");
        }
        internal void Click(string label) => Invoke(presentation!.GetVisualDescendants().OfType<Button>()
            .Single(button => Equals(button.Content, label)));
        static void Invoke(Button button) => button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        internal void Hide()
        {
            if (workspace != null) workspace.Hide(); else view.SetActive(false);
            Window.Hide();
        }
        public void Dispose()
        {
            if (workspace != null) workspace.Dispose(); else view.Dispose();
            Window.Content = null;
            Window.Close();
        }
    }

    static void Check(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
