// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.TextInput;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Platform.Storage;

namespace Chrix.Wayland;

sealed class GuestSurface : Control
{
    readonly List<Image> images = [];
    readonly HashSet<uint> pressed = [];
    readonly Func<IReadOnlyList<string>, Task<WaylandDropResult>>? drop;
    readonly GuestImeClient ime;
    IPointer? capture;
    Point? pendingMotion;
    long revision = -1;
    bool active, composing, hasDeferred;
    uint deferredCode;
    long fingerScrollAt;
    int logicalWidth, logicalHeight;
    (int W, int H, int Scale) lastSize;
    double zoom, left, top;
    internal WaylandWindow Window { get; }
    internal Task<WaylandDropResult> LastDrop { get; private set; } = Task.FromResult(new WaylandDropResult(false, 0, 0, ""));
    internal bool IsComposing => composing;
    internal long ClipboardTicket => active && IsFocused ? Window.Relay.Display.Ticket(Window) : 0;
    internal bool CanUseClipboard => ClipboardTicket != 0 && Window.HasTextClipboard;
    internal GuestSurface(WaylandWindow window, Func<IReadOnlyList<string>, Task<WaylandDropResult>>? drop = null)
    {
        Window = window; this.drop = drop; ime = new(this);
        Focusable = true;
        ClipToBounds = true;
        DragDrop.SetAllowDrop(this, true);
        DragDrop.AddDragOverHandler(this, OnDragOver);
        DragDrop.AddDropHandler(this, OnDrop);
        GotFocus += (_, _) => { if (active) Window.Focus(true); };
        LostFocus += (_, _) => LoseInput();
        TextInputMethodClientRequested += (_, e) => { if (active && Window.HasTextInput) e.Client = ime; };
        DetachedFromVisualTree += (_, _) => SetActive(false);
    }
    internal void SetActive(bool enable)
    {
        if (active == enable) return;
        active = enable; lastSize = default;
        if (!active) { LoseInput(); ClearImages(); composing = false; fingerScrollAt = 0; }
        InvalidateVisual();
    }
    internal void Refresh()
    {
        if (!active || !Window.IsAlive) return;
        if (fingerScrollAt != 0 && Environment.TickCount64 - fingerScrollAt >= 120) FlushFingerScroll();
        double screenScale = TopLevel.GetTopLevel(this)?.RenderScaling ?? 1;
        var size = ((int)Math.Clamp(Bounds.Width, 0, Wire.Dimension), (int)Math.Clamp(Bounds.Height, 0, Wire.Dimension),
            (int)Math.Clamp(Math.Ceiling(screenScale), 1, 8));
        if (size.Item1 > 0 && size.Item2 > 0 && size != lastSize && Window.Configure(size.Item1, size.Item2, size.Item3)) lastSize = size;
        if (Window.Revision != revision) InvalidateVisual();
        if (pendingMotion is { } point)
        {
            pendingMotion = null;
            SendPosition(point);
        }
    }
    void LoseInput()
    {
        FlushFingerScroll();
        composing = false; hasDeferred = false; deferredCode = 0;
        Window.Focus(false);
        pendingMotion = null;
        pressed.Clear();
        var p = capture; capture = null;
        if (ReferenceEquals(p?.Captured, this)) p!.Capture(null);
    }
    void FlushFingerScroll()
    {
        if (fingerScrollAt == 0) return;
        fingerScrollAt = 0;
        if (active) Window.ScrollStop();
    }
    void ClearImages()
    {
        foreach (var image in images) image.Dispose();
        images.Clear(); revision = -1; zoom = 0;
    }
    public override void Render(DrawingContext dc)
    {
        base.Render(dc);
        var area = new Rect(Bounds.Size);
        dc.FillRectangle(Brushes.Black, area);
        if (!active || !Window.IsAlive || Window.Relay.Display.Suspended) { ClearImages(); return; }
        if (Window.Revision != revision) UpdateImages();
        if (!Window.IsAlive || images.Count == 0 || logicalWidth <= 0 || logicalHeight <= 0) { zoom = 0; return; }
        zoom = Math.Min(1, Math.Min(area.Width / logicalWidth, area.Height / logicalHeight));
        if (!(zoom > 0)) return;
        left = (area.Width - zoom * logicalWidth) / 2; top = (area.Height - zoom * logicalHeight) / 2;
        using var clip = dc.PushClip(area);
        foreach (var i in images)
        {
            if (!Window.IsAlive || Window.Relay.Display.Suspended) return;
            dc.DrawImage(i.Bitmap, new Rect(i.Bitmap.Size), new Rect(left + i.X * zoom, top + i.Y * zoom,
                i.Width * zoom / i.Scale, i.Height * zoom / i.Scale));
        }
    }
    void UpdateImages()
    {
        var old = images.ToArray(); images.Clear();
        var reused = new HashSet<Image>();
        try
        {
            using var scene = Window.AcquireScene();
            if (scene == null) return;
            logicalWidth = scene.Width; logicalHeight = scene.Height;
            // A bitmap only keeps an identity weak reference, not an uncharged copy of
            // pixels from a previous CPU scene. Reclaim replaced bitmaps before allocating.
            var livePixels = new HashSet<CpuPixels>();
            foreach (var layer in scene.Layers) livePixels.Add(layer.Pixels);
            foreach (var stale in old.Where(i => !i.Source.TryGetTarget(out var source) || !livePixels.Contains(source))) stale.Dispose();
            foreach (var layer in scene.Layers)
            {
                if (!Window.IsAlive || Window.Relay.Display.Suspended) { ClearImages(); return; }
                var cached = old.FirstOrDefault(i => !reused.Contains(i) && i.Source.TryGetTarget(out var source) && ReferenceEquals(source, layer.Pixels));
                if (cached != null) { reused.Add(cached); cached.Move(layer); images.Add(cached); }
                else if (Image.Create(Window, layer) is { } fresh) images.Add(fresh);
                else
                {
                    // No allocation outside the common staging budget. Do not display
                    // a partially composed or stale surface in place of a rejected frame.
                    ClearImages(); revision = scene.Revision; return;
                }
            }
            revision = scene.Revision;
        }
        finally { foreach (var image in old) if (!reused.Contains(image)) image.Dispose(); }
    }
    sealed class Image(SceneLayer layer, WriteableBitmap bitmap, IDisposable debit) : IDisposable
    {
        internal WeakReference<CpuPixels> Source { get; } = new(layer.Pixels);
        internal int X = layer.X, Y = layer.Y, Scale = layer.Scale;
        internal int Width { get; } = layer.PixelWidth;
        internal int Height { get; } = layer.PixelHeight;
        internal WriteableBitmap Bitmap { get; } = bitmap;
        bool disposed;
        internal void Move(SceneLayer next) { X = next.X; Y = next.Y; Scale = next.Scale; }
        public void Dispose() { if (disposed) return; disposed = true; Bitmap.Dispose(); debit.Dispose(); }
        internal static Image? Create(WaylandWindow window, SceneLayer layer)
        {
            int maxRow = checked((layer.PixelWidth * 4 + 255) & ~255);
            var reserved = window.ReservePresentationBytes(checked(maxRow * layer.PixelHeight));
            if (reserved == null) return null;
            WriteableBitmap? bitmap = null;
            try
            {
                bitmap = new(new PixelSize(layer.PixelWidth, layer.PixelHeight), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Premul);
                using (var target = bitmap.Lock())
                {
                    if (target.RowBytes > maxRow) return null;
                    for (int y = 0; y < layer.PixelHeight; y++)
                    {
                        if (!window.IsAlive || window.Relay.Display.Suspended) return null;
                        layer.CopyRow(y, IntPtr.Add(target.Address, checked(y * target.RowBytes)), target.RowBytes);
                    }
                }
                var result = new Image(layer, bitmap, reserved);
                bitmap = null; reserved = null;
                return result;
            }
            finally { bitmap?.Dispose(); reserved?.Dispose(); }
        }
    }

    bool Position(Point point, out double x, out double y)
    {
        x = y = 0;
        if (!active || !IsFocused || !(zoom > 0) || !Window.IsFocused) return false;
        x = (point.X - left) / zoom;
        y = (point.Y - top) / zoom;
        return pressed.Count != 0 || x >= 0 && x < logicalWidth && y >= 0 && y < logicalHeight;
    }
    bool SendPosition(Point point)
    {
        if (Position(point, out double x, out double y)) return Window.Pointer(x, y);
        if (active && pressed.Count == 0) Window.PointerLeave();
        return false;
    }
    bool Move(PointerEventArgs e)
    {
        pendingMotion = null;
        return e.Pointer.Type != PointerType.Touch && SendPosition(e.GetPosition(this));
    }
    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        // Keep only the newest hover/drag position per UI refresh. Buttons and wheels
        // still send their exact coordinates before the corresponding Wayland event.
        if (!active || !Window.IsFocused || e.Pointer.Type == PointerType.Touch) return;
        pendingMotion = e.GetPosition(this);
        e.Handled = true;
    }
    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        pendingMotion = null;
        FlushFingerScroll();
        if (active && pressed.Count == 0) Window.PointerLeave();
    }
    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!active || !Window.IsAlive || !(zoom > 0) || e.Pointer.Type == PointerType.Touch) return;
        uint button = ButtonCode(e.GetCurrentPoint(this).Properties.PointerUpdateKind);
        if (button == 0 || !Focus() || !Window.Focus(true) || !Move(e)) return;
        if (Window.Button(button, true))
        {
            pressed.Add(button); capture = e.Pointer; capture.Capture(this); e.Handled = true;
        }
    }
    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        uint button = ButtonCode(e.GetCurrentPoint(this).Properties.PointerUpdateKind);
        if (!active || !pressed.Contains(button)) return;
        Move(e);
        Window.Button(button, false);
        pressed.Remove(button);
        e.Handled = true;
        if (pressed.Count == 0 && !Position(e.GetPosition(this), out _, out _)) Window.PointerLeave();
        if (pressed.Count == 0) { var p = capture; capture = null; p?.Capture(null); }
    }
    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    { base.OnPointerCaptureLost(e); if (ReferenceEquals(capture, e.Pointer)) LoseInput(); }
    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        if (!Move(e)) return;
        if (IsFingerDelta(e.Delta))
        {
            fingerScrollAt = Environment.TickCount64;
            if (Window.ScrollFinger(-e.Delta.X, -e.Delta.Y)) e.Handled = true;
        }
        else
        {
            FlushFingerScroll();
            if (Window.Scroll(-e.Delta.X, -e.Delta.Y)) e.Handled = true;
        }
    }
    // WM_POINTERWHEEL precision-touchpad deltas are fractional; wheel notches are whole.
    static bool IsFingerDelta(Vector delta)
    {
        static bool Whole(double v) => Math.Abs(v - Math.Round(v)) < 1e-6;
        return !(Whole(delta.X) && Whole(delta.Y));
    }

    // ---- host file drop: explicit user gesture, bound to the focused lease epoch ----
    bool CanDrop => active && IsFocused && drop != null && Window.TryDropPermit(out _);
    void OnDragOver(object? sender, DragEventArgs e)
    {
        e.DragEffects = CanDrop && e.DataTransfer.TryGetFiles() is { Length: > 0 } ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }
    void OnDrop(object? sender, DragEventArgs e)
    {
        e.Handled = true;
        e.DragEffects = DragDropEffects.None;
        if (!CanDrop || drop == null) return;
        var files = new List<string>();
        foreach (var item in e.DataTransfer.TryGetFiles() ?? [])
            if (item.TryGetLocalPath() is { Length: > 0 } path) files.Add(path);
        if (files.Count == 0) return;
        e.DragEffects = DragDropEffects.Copy;
        LastDrop = DeliverAsync(files);
    }
    async Task<WaylandDropResult> DeliverAsync(IReadOnlyList<string> files)
    {
        try { return await drop!(files); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException)
        { return new(false, 0, files.Count, "The dropped files could not be delivered."); }
    }

    // ---- text input v3: host IME preedit/commit for the focused guest text input ----
    sealed class GuestImeClient(GuestSurface owner) : TextInputMethodClient
    {
        public override Visual TextViewVisual => owner;
        public override bool SupportsPreedit => true;
        public override bool SupportsSurroundingText => false;
        public override string SurroundingText => "";
        public override Rect CursorRectangle => default;
        public override TextSelection Selection { get; set; }
        public override void SetPreeditText(string? preeditText, int? cursorPos) => owner.HostPreedit(preeditText);
    }
    void HostPreedit(string? text)
    {
        if (!active) return;
        composing = !string.IsNullOrEmpty(text);
        if (composing) { hasDeferred = false; deferredCode = 0; }
        if (Window.HasTextInput) Window.PreeditText(text);
    }
    protected override void OnTextInput(TextInputEventArgs e)
    {
        base.OnTextInput(e);
        if (!active || !IsFocused || !Window.HasTextInput) return;
        string? text = e.Text;
        if (string.IsNullOrEmpty(text)) return;
        if ((composing || !IsPlainAscii(text)) && Window.CommitText(text))
        {
            composing = false; hasDeferred = false; deferredCode = 0;
            e.Handled = true;
            return;
        }
        // A plain WM_CHAR for a deferred printable key proves the host IME did not consume
        // it: forward the held key-down before its key-up in the same order.
        if (hasDeferred)
        {
            uint code = deferredCode; hasDeferred = false; deferredCode = 0;
            Window.Key(code, true);
        }
        e.Handled = true;
    }
    static bool IsPlainAscii(string text) => text.Length == 1 && text[0] is >= ' ' and <= '~';

    protected override void OnKeyDown(KeyEventArgs e) { base.OnKeyDown(e); Key(e, true); }
    protected override void OnKeyUp(KeyEventArgs e) { base.OnKeyUp(e); Key(e, false); }
    void Key(KeyEventArgs e, bool down)
    {
        uint code = Evdev.For(e.PhysicalKey);
        if (!active || !IsFocused || code == 0) return;
        if (composing)
        {
            // The host IME owns the keyboard while it composes for the guest text input.
            e.Handled = true;
            return;
        }
        if (Window.TextInputEnabled && IsImeTextKey(e.PhysicalKey) &&
            (e.KeyModifiers & (KeyModifiers.Control | KeyModifiers.Alt | KeyModifiers.Meta)) == 0)
        {
            // Hold printable keys until WM_CHAR or an IME composition answers them, so a
            // committed IME string is never also injected as raw printable key text.
            if (down) { hasDeferred = true; deferredCode = code; e.Handled = true; return; }
            if (hasDeferred && deferredCode == code)
            {
                // Key-up without WM_CHAR: shortcut or dead key, replay the held stroke.
                hasDeferred = false; deferredCode = 0;
                Window.Key(code, true); Window.Key(code, false);
                e.Handled = true; return;
            }
        }
        if (hasDeferred && down) { hasDeferred = false; deferredCode = 0; }
        if (Window.Key(code, down)) e.Handled = true;
    }
    static bool IsImeTextKey(PhysicalKey k) => k switch
    {
        PhysicalKey.Space or PhysicalKey.Backquote or PhysicalKey.Minus or PhysicalKey.Equal or
        PhysicalKey.BracketLeft or PhysicalKey.BracketRight or PhysicalKey.Backslash or
        PhysicalKey.Semicolon or PhysicalKey.Quote or PhysicalKey.Comma or PhysicalKey.Period or
        PhysicalKey.Slash or PhysicalKey.IntlBackslash => true,
        >= PhysicalKey.A and <= PhysicalKey.Z => true,
        >= PhysicalKey.Digit0 and <= PhysicalKey.Digit9 => true,
        _ => false
    };

    static uint ButtonCode(PointerUpdateKind kind) => kind switch
    {
        PointerUpdateKind.LeftButtonPressed or PointerUpdateKind.LeftButtonReleased => 272,
        PointerUpdateKind.RightButtonPressed or PointerUpdateKind.RightButtonReleased => 273,
        PointerUpdateKind.MiddleButtonPressed or PointerUpdateKind.MiddleButtonReleased => 274,
        PointerUpdateKind.XButton1Pressed or PointerUpdateKind.XButton1Released => 275,
        PointerUpdateKind.XButton2Pressed or PointerUpdateKind.XButton2Released => 276,
        _ => 0
    };
}

internal static class Evdev
{
    // Physical positions, not the Windows virtual-key value or the produced character.
    internal static uint For(PhysicalKey k) => k switch
    {
        PhysicalKey.Escape => 1,
        >= PhysicalKey.Digit1 and <= PhysicalKey.Digit9 => 2u + (uint)(k - PhysicalKey.Digit1),
        PhysicalKey.Digit0 => 11, PhysicalKey.Minus => 12, PhysicalKey.Equal => 13, PhysicalKey.Backspace => 14, PhysicalKey.Tab => 15,
        PhysicalKey.Q => 16, PhysicalKey.W => 17, PhysicalKey.E => 18, PhysicalKey.R => 19, PhysicalKey.T => 20, PhysicalKey.Y => 21,
        PhysicalKey.U => 22, PhysicalKey.I => 23, PhysicalKey.O => 24, PhysicalKey.P => 25,
        PhysicalKey.BracketLeft => 26, PhysicalKey.BracketRight => 27, PhysicalKey.Enter => 28, PhysicalKey.ControlLeft => 29,
        PhysicalKey.A => 30, PhysicalKey.S => 31, PhysicalKey.D => 32, PhysicalKey.F => 33, PhysicalKey.G => 34, PhysicalKey.H => 35,
        PhysicalKey.J => 36, PhysicalKey.K => 37, PhysicalKey.L => 38, PhysicalKey.Semicolon => 39, PhysicalKey.Quote => 40,
        PhysicalKey.Backquote => 41, PhysicalKey.ShiftLeft => 42, PhysicalKey.Backslash => 43,
        PhysicalKey.Z => 44, PhysicalKey.X => 45, PhysicalKey.C => 46, PhysicalKey.V => 47, PhysicalKey.B => 48, PhysicalKey.N => 49,
        PhysicalKey.M => 50, PhysicalKey.Comma => 51, PhysicalKey.Period => 52, PhysicalKey.Slash => 53, PhysicalKey.ShiftRight => 54,
        PhysicalKey.NumPadMultiply => 55, PhysicalKey.AltLeft => 56, PhysicalKey.Space => 57, PhysicalKey.CapsLock => 58,
        >= PhysicalKey.F1 and <= PhysicalKey.F10 => 59u + (uint)(k - PhysicalKey.F1),
        PhysicalKey.NumLock => 69, PhysicalKey.ScrollLock => 70,
        PhysicalKey.NumPad7 => 71, PhysicalKey.NumPad8 => 72, PhysicalKey.NumPad9 => 73, PhysicalKey.NumPadSubtract => 74,
        PhysicalKey.NumPad4 => 75, PhysicalKey.NumPad5 => 76, PhysicalKey.NumPad6 => 77, PhysicalKey.NumPadAdd => 78,
        PhysicalKey.NumPad1 => 79, PhysicalKey.NumPad2 => 80, PhysicalKey.NumPad3 => 81, PhysicalKey.NumPad0 => 82, PhysicalKey.NumPadDecimal => 83,
        PhysicalKey.IntlBackslash => 86, PhysicalKey.F11 => 87, PhysicalKey.F12 => 88,
        PhysicalKey.NumPadEnter => 96, PhysicalKey.ControlRight => 97, PhysicalKey.NumPadDivide => 98, PhysicalKey.PrintScreen => 99,
        PhysicalKey.AltRight => 100, PhysicalKey.Home => 102, PhysicalKey.ArrowUp => 103, PhysicalKey.PageUp => 104,
        PhysicalKey.ArrowLeft => 105, PhysicalKey.ArrowRight => 106, PhysicalKey.End => 107, PhysicalKey.ArrowDown => 108,
        PhysicalKey.PageDown => 109, PhysicalKey.Insert => 110, PhysicalKey.Delete => 111, PhysicalKey.Pause => 119,
        PhysicalKey.MetaLeft => 125, PhysicalKey.MetaRight => 126, PhysicalKey.ContextMenu => 127,
        _ => 0
    };
}
