// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Input.Platform;
using Avalonia.Input.TextInput;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Chrix.Ui;
using Chrix.Wayland;

sealed class PresenterTests
{
    public sealed class TestApp : Application
    {
        public override void Initialize() => Styles.Add(new FluentTheme());
    }
    [STAThread]
    static int Main(string[] args)
    {
        AppBuilder.Configure<TestApp>().UseSkia().UseHeadless(new() { UseHeadlessDrawing = false }).SetupWithoutStarting();
        AvaloniaSynchronizationContext.InstallIfNeeded();
        try
        {
            if (args is ["--real-guest", ..]) return RealGuest.Run(args[1..]);
            bool benchmark = args is ["--shm-ab"] or ["--shm-ab", _];
            int frames = 6;
            if (args.Length != 0 && (!benchmark || (args.Length == 2 && (!int.TryParse(args[1], out frames) || frames is < 1 or > 120))))
                throw new ArgumentException("Expected --shm-ab [frames per path, 1..120] or --real-guest ...");
            async Task Run()
            {
                if (benchmark) { await ShmTests.Benchmark(frames); return; }
                await ProtocolTests.Run(Test);
                await BrokerTests.Run();
                await ShmTests.Run();
                await FeatureTests.Run();
                await DropTests.Run();
                await ImeSurface();
            }
            var run = Run();
            long due = Environment.TickCount64 + (benchmark ? 60000 + 5000 * frames : 40000);
            while (!run.IsCompleted && Environment.TickCount64 < due)
            { Dispatcher.UIThread.RunJobs(); Thread.Sleep(5); }
            Check(run.IsCompleted, "presenter fixture timed out");
            run.GetAwaiter().GetResult();
            if (benchmark) return 0;
            Console.WriteLine("PASS P6 Presenter: Avalonia Headless/Skia frame, tab selection, scoped key, pointer, wheel, two-way UTF-8 clipboard, text-input v3 IME, touchpad axis and host file drop");
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
    }
    static async Task Test(WaylandEndpoint endpoint, WaylandDisplay display, WaylandWindow guestWindow, ProtocolTests.Guest guest)
    {
        var drops = new List<WaylandDropRequest>();
        var presenter = new AvaloniaWaylandPresenter((identity, _) =>
        {
            Check(identity.InstanceId == endpoint.InstanceId && endpoint.RunId == display.RunId, "approved expected run and instance");
            return ValueTask.FromResult(display);
        }, (request, cancellation) =>
        {
            drops.Add(request);
            return ValueTask.FromResult(new WaylandDropResult(true, request.Files.Count, 0, "fixture drop"));
        });
        using var attachment = await presenter.AttachAsync(new("fixture", endpoint.InstanceId), default);
        Check(attachment.View.Parent == null && !guestWindow.IsFocused, "attaching grants no ambient keyboard focus");
        var host = new Window { Width = 640, Height = 360, Content = attachment.View };
        try
        {
            host.Show(); attachment.SetActive(true);
            Dispatcher.UIThread.RunJobs();
            var tab = (TabItem)attachment.View.GetVisualDescendants().OfType<TabControl>().Single().Items.Single()!;
            var surface = (Control)tab.Content!;
            Check((string?)tab.Header == "Linux · fixture window" && surface.Bounds.Width > 0, "one visible tab per true toplevel");
            var center = surface.TranslatePoint(new Point(surface.Bounds.Width / 2, surface.Bounds.Height / 2), host)!.Value;
            bool painted = false;
            for (int i = 0; i < 20 && !painted; i++)
            {
                using var frame = host.CaptureRenderedFrame();
                if (frame != null)
                {
                    using var target = frame.Lock(); var pixel = new byte[4];
                    for (int y = -2; y <= 2; y++) for (int x = -2; x <= 2; x++)
                    {
                        int at = checked(((int)center.Y + y) * target.RowBytes + ((int)center.X + x) * 4);
                        Marshal.Copy(IntPtr.Add(target.Address, at), pixel, 0, 4);
                        if (pixel.Take(3).Any(c => c is > 0 and <= 19)) painted = true;
                    }
                }
                if (!painted) await Task.Delay(15);
            }
            Check(painted, "Skia copied the actual guest fixture colors into the presented window");
            Check(surface.Focus() && guestWindow.IsFocused, "only focused surface has the input ticket");
            host.KeyPressQwerty(PhysicalKey.F5, RawInputModifiers.None);
            var key = await guest.Until(e => e.Native(1, 8, 3) && e.U32(24) == 63);
            Check(key.U32(28) == 1, "Avalonia physical F5 maps to Linux evdev 63");
            guest.Native(6, 0, 1, w => w.U32(25)); // pointer
            host.MouseMove(center, RawInputModifiers.None);
            host.MouseDown(center, MouseButton.Left, RawInputModifiers.None);
            host.MouseUp(center, MouseButton.Left, RawInputModifiers.LeftMouseButton);
            var pointer = await guest.Until(e => e.Native(1, 25, 0));
            Check(pointer.U32(20) == 10 && pointer.U32(24) < 512 && pointer.U32(28) < 512,
                "Avalonia coordinates map to the guest surface rather than the host window");
            var button = await guest.Until(e => e.Native(1, 25, 3) && e.U32(28) == 1);
            Check(button.U32(24) == 272, "Avalonia left click maps to evdev BTN_LEFT");
            host.MouseWheel(center, new Vector(0, 1), RawInputModifiers.None);
            var wheel = await guest.Until(e => e.Native(1, 25, 4));
            Check(wheel.U32(20) == 0 && unchecked((int)wheel.U32(24)) == -3840, "wheel becomes a vertical Wayland axis event");
            await Clipboard(host, attachment, guest, button.U32(16));
            await DropAndIme(attachment, surface, endpoint, guest, drops);
            attachment.SetActive(false);
            Check(!guestWindow.IsFocused && !guestWindow.Key(63, true), "page deactivation immediately drops input eligibility");
            host.KeyPressQwerty(PhysicalKey.F6, RawInputModifiers.None);
            await guest.Until(e => e.Native(1, 8, 2));
            guest.Request(RequestKind.Poll, 0);
            Check(!guest.Seen.Any(e => e.Native(1, 8, 3) && e.U32(24) == 64), "hidden presenter cannot deliver key events");
        }
        finally { host.Content = null; host.Close(); }
        attachment.Dispose();
        Check(!guestWindow.IsAlive && display.Windows.Count == 0, "disposed view revokes its leased epoch");

        using var wrong = new WaylandEndpoint(new string('e', 32), endpoint.RunId, Guid.NewGuid());
        var wrongPresenter = new AvaloniaWaylandPresenter((_, _) => ValueTask.FromResult(wrong.Attach()));
        bool rejected = false;
        try { using var never = await wrongPresenter.AttachAsync(new("fixture", endpoint.InstanceId), default); }
        catch (InvalidOperationException) { rejected = true; }
        Check(rejected, "wrong-instance display rejected even after acquire returns");
        using var fresh = wrong.Attach(); // incorrect lease was disposed, not leaked
    }
    static async Task DropAndIme(IChrixWaylandAttachment attachment, Control surface, WaylandEndpoint endpoint,
        ProtocolTests.Guest guest, List<WaylandDropRequest> drops)
    {
        var control = (GuestSurface)surface;
        string folder = Path.Combine(Path.GetTempPath(), "chrix-g7-presenter-" + Guid.NewGuid().ToString("N"), "secret");
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, "child.txt");
        File.WriteAllText(path, "presenter-drop");
        try
        {
            using var transfer = FileTransfer(path);
            var over = new DragEventArgs(DragDrop.DragOverEvent, transfer, surface, new Point(10, 10), KeyModifiers.None);
            surface.RaiseEvent(over);
            Check(over.DragEffects == DragDropEffects.Copy, "an active focused guest surface accepts a file drag");
            surface.RaiseEvent(new DragEventArgs(DragDrop.DropEvent, transfer, surface, new Point(10, 10), KeyModifiers.None));
            var dropped = await control.LastDrop.WaitAsync(TimeSpan.FromSeconds(2));
            Check(dropped.Ok && dropped.Delivered == 1 && drops.Count == 1 && drops[0].Files.SequenceEqual(new[] { path }),
                "Avalonia drop reaches the host handler with the resolved local path");
            Check(drops[0].Permit.InstanceId == endpoint.InstanceId && drops[0].Permit.RunId == endpoint.RunId &&
                drops[0].Permit.Epoch == guest.Epoch && drops[0].Permit.IsValid,
                "the drop permit is bound to the display instance, run and relay epoch");
            attachment.SetActive(false);
            var inactive = new DragEventArgs(DragDrop.DragOverEvent, transfer, surface, new Point(10, 10), KeyModifiers.None);
            surface.RaiseEvent(inactive);
            Check(inactive.DragEffects == DragDropEffects.None, "an inactive surface refuses files");
            var before = control.LastDrop;
            surface.RaiseEvent(new DragEventArgs(DragDrop.DropEvent, transfer, surface, new Point(10, 10), KeyModifiers.None));
            Check(ReferenceEquals(before, control.LastDrop) && drops.Count == 1, "an inactive surface never invokes the host drop handler");
        }
        finally { try { Directory.Delete(Path.GetDirectoryName(folder)!, recursive: true); } catch (IOException) { } }
    }

    static DataTransfer FileTransfer(string path)
    {
        var helpers = typeof(DataFormat).Assembly.GetType("Avalonia.Platform.Storage.FileIO.StorageProviderHelpers", throwOnError: true)!;
        var create = helpers.GetMethod("TryCreateBclStorageItem", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("storage helper missing");
        var item = (IStorageItem)(create.Invoke(null, [path]) ?? throw new InvalidOperationException("fixture file missing"));
        var transfer = new DataTransfer();
        transfer.Add(DataTransferItem.CreateFile(item));
        return transfer;
    }

    // Avalonia text-input v3 wiring against a display lease that negotiated textInputV3.
    static async Task ImeSurface()
    {
        using var fx = await FeatureTests.Setup(textInput: true);
        var presenter = new AvaloniaWaylandPresenter((identity, _) =>
        {
            Check(identity.InstanceId == fx.Endpoint.InstanceId, "approved fixture instance");
            return ValueTask.FromResult(fx.Display);
        });
        using var attachment = await presenter.AttachAsync(new("fixture", fx.Endpoint.InstanceId), default);
        var host = new Window { Width = 640, Height = 360, Content = attachment.View };
        try
        {
            host.Show(); attachment.SetActive(true);
            Dispatcher.UIThread.RunJobs();
            var surface = (GuestSurface)((TabItem)((TabControl)attachment.View.GetVisualDescendants().OfType<TabControl>().Single()).Items.Single()!).Content!;
            Check(surface.Focus() && fx.Window.IsFocused, "surface focus grants the window input ticket");
            fx.Guest.Bind(8, "zwp_text_input_manager_v3", 1, 15);
            fx.Guest.Native(15, 1, 1, w => { w.U32(16); w.U32(6); });
            var client = new TextInputMethodClientRequestedEventArgs { RoutedEvent = InputElement.TextInputMethodClientRequestedEvent };
            surface.RaiseEvent(client);
            Check(client.Client != null, "focused surface supplies a text input method client to the host IME");
            fx.Guest.Native(16, 1, 1); // enable
            fx.Guest.Native(16, 7, 1); // commit
            await fx.Guest.Until(e => e.Native(1, 16, 5));
            await Wait(() => fx.Window.TextInputEnabled);
            client.Client!.SetPreeditText("ni", 2);
            var preedit = await fx.Guest.Until(e => e.Native(1, 16, 2));
            Check(preedit.U32(16) == 3 && preedit.Payload.AsSpan(20, 2).SequenceEqual("ni"u8), "host preedit reaches the guest text input");
            Check(surface.IsComposing, "preedit marks host IME composition active");
            host.KeyPressQwerty(PhysicalKey.B, RawInputModifiers.None);
            await Task.Delay(40); fx.Guest.Request(RequestKind.Poll, 0);
            Check(!fx.Guest.Seen.Any(e => e.Native(1, 8, 3) && e.U32(24) == 48), "keys composing an IME string are not injected as raw keys");
            client.Client.SetPreeditText(null);
            surface.RaiseEvent(new TextInputEventArgs { RoutedEvent = InputElement.TextInputEvent, Text = "你好" });
            var commit = await fx.Guest.Until(e => e.Native(1, 16, 3));
            Check(commit.U32(16) == 7 && commit.Payload.AsSpan(20, 6).SequenceEqual("你好"u8),
                "one IME commit injects commit_string text, not printable key text");
            Check(!surface.IsComposing, "commit ends host composition");
        }
        finally { host.Content = null; host.Close(); }
    }
    static async Task Wait(Func<bool> condition)
    {
        long deadline = Environment.TickCount64 + 2000;
        while (!condition()) { Check(Environment.TickCount64 < deadline, "host state did not converge"); await Task.Delay(5); }
    }

    static async Task Clipboard(Window host, IChrixWaylandAttachment attachment, ProtocolTests.Guest guest, uint serial)
    {
        var clipboard = host.Clipboard ?? throw new InvalidOperationException("Missing Headless clipboard");
        var buttons = attachment.View.GetVisualDescendants().OfType<Button>().ToArray();
        Button Find(string text) => buttons.Single(button => Equals(button.Content, text));
        // A new wl_data_source is required after park cancelled the old selection.
        guest.Native(7, 0, 1, w => w.U32(32));
        guest.Native(32, 0, 1, w => w.String("text/plain;charset=utf-8"));
        guest.Native(9, 1, 1, w => { w.U32(32); w.U32(serial); });
        Find("Copy guest text").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var source = await guest.Until(e => e.Native(1, 32, 1));
        uint transfer = source.U32(12 + (int)source.U32(0));
        byte[] text = "guest 文本"u8.ToArray();
        guest.Clip(transfer, 0, 0, text);
        guest.Clip(transfer, (uint)text.Length, 1, []);
        long deadline = Environment.TickCount64 + 2000;
        while (await clipboard.TryGetTextAsync() != "guest 文本")
        {
            Check(Environment.TickCount64 < deadline, "guest selection did not reach the host clipboard");
            await Task.Delay(5);
        }
        await clipboard.SetTextAsync("host 文本");
        Find("Paste host text").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var offer = await guest.Until(e => e.Native(1, 9, 0));
        guest.Native(offer.U32(16), 1, 1, w => w.String("text/plain;charset=utf-8"), FdKind.ClipboardSink, 2);
        var chunk = await guest.Until(e => e.Kind == EventKind.ClipboardData && e.U32(0) == 2 && e.U16(8) == 0);
        var end = await guest.Until(e => e.Kind == EventKind.ClipboardData && e.U32(0) == 2 && e.U16(8) == 1);
        Check(chunk.Payload.AsSpan(16).SequenceEqual("host 文本"u8) && end.U32(4) == chunk.U32(12),
            "an explicit Headless paste reaches the guest as complete UTF-8");
    }

    static void Check(bool ok, string text) { if (!ok) throw new InvalidOperationException(text); }
}
