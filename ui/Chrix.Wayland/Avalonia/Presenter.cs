// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Threading;
using Chrix.Ui;

namespace Chrix.Wayland;

/// <summary>Trusted P5 adapter. The host supplies the current-run, policy-checked lease acquisition;
/// it must not authorize by machine name, guest CID, epoch, or a UI preference alone.</summary>
public sealed class AvaloniaWaylandPresenter(Func<ChrixMachineIdentity, CancellationToken, ValueTask<WaylandDisplay>> acquire,
    WaylandDropHandler? drop = null) : IChrixWaylandPresenter
{
    public async ValueTask<IChrixWaylandAttachment> AttachAsync(ChrixMachineIdentity machine, CancellationToken cancellationToken)
    {
        Dispatcher.UIThread.VerifyAccess();
        ArgumentNullException.ThrowIfNull(acquire);
        cancellationToken.ThrowIfCancellationRequested();
        var display = await acquire(machine, cancellationToken);
        try
        {
            Dispatcher.UIThread.VerifyAccess();
            cancellationToken.ThrowIfCancellationRequested();
            if (!display.Valid || !StringComparer.Ordinal.Equals(machine.InstanceId, display.InstanceId))
                throw new InvalidOperationException("The display lease does not belong to the selected machine instance.");
            return new Attachment(display, machine, drop);
        }
        catch { display.Dispose(); throw; }
    }

    sealed class Attachment : IChrixWaylandAttachment
    {
        readonly WaylandDisplay display;
        readonly ChrixMachineIdentity machine;
        readonly WaylandDropHandler? drop;
        readonly TabControl tabs = new() { Margin = new Thickness(0, 6, 0, 0) };
        readonly TextBlock state = new() { Margin = new Thickness(0, 3, 0, 3) };
        readonly TextBlock transferState = new() { TextWrapping = global::Avalonia.Media.TextWrapping.Wrap };
        readonly Button copy = new() { Content = "Copy guest text", Focusable = false };
        readonly Button paste = new() { Content = "Paste host text", Focusable = false };
        readonly Button close = new() { Content = "Request guest window close", Focusable = false };
        readonly DispatcherTimer refresh = new() { Interval = TimeSpan.FromMilliseconds(33) };
        readonly Dictionary<WaylandWindow, (TabItem Tab, GuestSurface Surface)> windows = [];
        readonly CancellationTokenSource ended = new();
        GuestSurface? selected;
        bool active, updating, disposed, clipboardBusy, dropBusy;
        public Control View { get; }
        public bool IsValid => !disposed && display.Valid;

        internal Attachment(WaylandDisplay lease, ChrixMachineIdentity machine, WaylandDropHandler? drop)
        {
            display = lease; this.machine = machine; this.drop = drop;
            var toolbar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { copy, paste, close } };
            var heading = new StackPanel { Children = { state, toolbar, transferState } };
            DockPanel.SetDock(heading, Dock.Top);
            View = new DockPanel { Children = { heading, tabs } };
            tabs.SelectionChanged += (_, _) => { if (!updating) Select(); };
            View.DetachedFromVisualTree += (_, _) => SetActive(false);
            copy.Click += async (_, _) => await ClipboardAsync(copyFromGuest: true);
            paste.Click += async (_, _) => await ClipboardAsync(copyFromGuest: false);
            close.Click += (_, _) => { if (active && selected is { } surface) surface.Window.Close(); };
            refresh.Tick += (_, _) => Refresh();
            Refresh();
        }

        public void SetActive(bool value)
        {
            Dispatcher.UIThread.VerifyAccess();
            if (disposed || active == value) return;
            active = value;
            if (value) { Refresh(); refresh.Start(); }
            else
            {
                refresh.Stop(); transferState.Text = null;
                selected?.SetActive(false);
                RefreshButtons();
            }
        }
        void Refresh()
        {
            if (disposed) return;
            updating = true;
            try
            {
                var current = display.Windows;
                foreach (var w in windows.Keys.Where(x => !current.Contains(x)).ToArray())
                {
                    var item = windows[w]; item.Surface.SetActive(false);
                    tabs.Items.Remove(item.Tab); windows.Remove(w);
                }
                foreach (var w in current)
                {
                    if (!windows.TryGetValue(w, out var item))
                    {
                        var surface = new GuestSurface(w, files => DropAsync(w, files));
                        item = (new TabItem { Content = surface }, surface);
                        windows.Add(w, item); tabs.Items.Add(item.Tab);
                    }
                    item.Tab.Header = Label(w.Title);
                }
                if (tabs.SelectedItem == null && tabs.Items.Count != 0) tabs.SelectedIndex = 0;
                state.Text = !display.Valid ? "Display authorization ended." : display.Suspended ? "Display paused for checkpoint." :
                    current.Count == 0 ? "Waiting for a new Linux window. Disconnected applications may need to reopen." :
                    "Linux display · software rendering";
            }
            finally { updating = false; }
            Select();
            selected?.Refresh();
        }
        void Select()
        {
            var next = (tabs.SelectedItem as TabItem)?.Content as GuestSurface;
            if (!ReferenceEquals(next, selected)) { selected?.SetActive(false); selected = next; transferState.Text = null; }
            selected?.SetActive(active && display.Valid && !display.Suspended);
            RefreshButtons();
        }
        void RefreshButtons()
        {
            close.IsEnabled = active && selected?.Window.IsAlive == true;
            copy.IsEnabled = paste.IsEnabled = active && !clipboardBusy && selected is { CanUseClipboard: true };
        }
        async Task ClipboardAsync(bool copyFromGuest)
        {
            if (!active || clipboardBusy || selected is not { CanUseClipboard: true } surface ||
                TopLevel.GetTopLevel(surface)?.Clipboard is not { } clipboard) return;
            long ticket = surface.ClipboardTicket;
            var token = ended.Token;
            bool StillCurrent() => !token.IsCancellationRequested && active && ReferenceEquals(selected, surface) &&
                ticket != 0 && ticket == surface.ClipboardTicket && surface.CanUseClipboard;
            if (!StillCurrent()) return;
            clipboardBusy = true; transferState.Text = null; RefreshButtons();
            try
            {
                if (copyFromGuest)
                {
                    string? text = await surface.Window.CopyTextAsync().WaitAsync(token);
                    if (StillCurrent())
                    {
                        if (text is not null) await clipboard.SetTextAsync(text);
                        else transferState.Text = "There is no complete guest text selection to copy.";
                    }
                }
                else
                {
                    string? text = await clipboard.TryGetTextAsync().WaitAsync(token);
                    if (StillCurrent() && (text == null || !surface.Window.PasteText(text)))
                        transferState.Text = "Paste requires allowed UTF-8 text of at most 4096 bytes.";
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (Exception e) when (e is InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
            { if (StillCurrent()) transferState.Text = "The host clipboard is unavailable."; }
            finally { clipboardBusy = false; if (!disposed) RefreshButtons(); }
        }
        async Task<WaylandDropResult> DropAsync(WaylandWindow window, IReadOnlyList<string> files)
        {
            Dispatcher.UIThread.VerifyAccess();
            static WaylandDropResult Reject(string message, int rejected) => new(false, 0, rejected, message);
            if (disposed || !active || display.Suspended || !display.Valid || selected?.Window != window ||
                !window.TryDropPermit(out var permit) || !permit.IsValid ||
                !StringComparer.Ordinal.Equals(permit.InstanceId, machine.InstanceId))
                return Reject("Drop is only accepted on the focused, active Linux window of this machine.", files.Count);
            if (drop == null) return Reject("This host has no approved share drop delivery configured.", files.Count);
            if (dropBusy) return Reject("A previous drop is still being delivered.", files.Count);
            dropBusy = true; transferState.Text = "Delivering dropped files to the guest…"; RefreshButtons();
            try
            {
                var result = await drop(new WaylandDropRequest(permit, files), ended.Token);
                if (!disposed) transferState.Text = result.Message;
                return result;
            }
            catch (OperationCanceledException) when (ended.Token.IsCancellationRequested)
            { return Reject("The display lease ended before the drop finished.", files.Count); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or TimeoutException or System.Text.Json.JsonException)
            { return Reject("The host could not deliver the dropped files.", files.Count); }
            finally { dropBusy = false; if (!disposed) RefreshButtons(); }
        }
        public void Dispose()
        {
            Dispatcher.UIThread.VerifyAccess();
            if (disposed) return;
            SetActive(false); disposed = true;
            // Revocation precedes removing the controls or disposing retained CPU bitmaps.
            display.Dispose(); ended.Cancel(); ended.Dispose();
            foreach (var item in windows.Values) item.Surface.SetActive(false);
            windows.Clear(); tabs.Items.Clear(); selected = null;
        }
        static string Label(string title)
        {
            // Guest metadata is not part of the host chrome or authority prompts.
            string safe = new(title.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format).Take(96).ToArray());
            return safe.Length == 0 ? "Linux" : "Linux · " + safe;
        }
    }
}
