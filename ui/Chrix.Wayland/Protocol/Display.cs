// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Runtime.InteropServices;

namespace Chrix.Wayland;

// Trusted local presentation lease. This is not a public Machine RPC or a RAM view.
public sealed class WaylandDisplay : IDisposable
{
    readonly WaylandEndpoint owner;
    readonly object ui = new(), clock = new();
    readonly List<WaylandWindow> windows = [];
    Relay? relay;
    WaylandWindow? desiredFocus;
    long focusSerial, pausedAt = -1, pausedTotal;
    volatile bool invalid, parked;
    internal bool Suspended => parked;
    internal bool Valid => !invalid;
    internal long Now { get { lock (clock) return (pausedAt >= 0 ? pausedAt : Environment.TickCount64) - pausedTotal; } }
    public bool ClipboardAllowed { get; }
    public bool TextInputAllowed { get; }
    public string InstanceId => owner.InstanceId;
    public string RunId => owner.RunId;

    internal WaylandDisplay(WaylandEndpoint owner, bool clipboard, bool textInput = false)
    { this.owner = owner; ClipboardAllowed = clipboard; TextInputAllowed = textInput; }
    internal ulong Epoch { get { lock (ui) return relay?.Epoch ?? 0; } }
    internal void SetParked(bool value)
    {
        lock (clock)
        {
            if (parked == value) return;
            if (value) pausedAt = Environment.TickCount64;
            else { pausedTotal += Environment.TickCount64 - pausedAt; pausedAt = -1; }
            parked = value;
        }
        lock (ui) { desiredFocus = null; Interlocked.Increment(ref focusSerial); }
    }
    internal void SetRelay(Relay? value)
    {
        lock (ui) { relay = value; desiredFocus = null; Interlocked.Increment(ref focusSerial); }
    }
    internal void Invalidate()
    {
        lock (ui) { invalid = true; desiredFocus = null; windows.Clear(); Interlocked.Increment(ref focusSerial); }
    }
    public void Dispose() => owner.Detach(this);

    public IReadOnlyList<WaylandWindow> Windows
    {
        get { lock (ui) return windows.Where(w => w.IsAlive).ToArray(); }
    }
    internal void Add(WaylandWindow w)
    {
        lock (ui)
        {
            if (!w.IsAlive) return;
            windows.RemoveAll(x => !x.IsAlive);
            if (windows.Count >= 64) throw new ClientError(Status.Limit);
            windows.Add(w);
        }
    }
    internal void Remove(WaylandWindow w)
    {
        lock (ui)
        {
            windows.Remove(w);
            if (ReferenceEquals(desiredFocus, w)) { desiredFocus = null; Interlocked.Increment(ref focusSerial); }
        }
    }
    internal bool AcceptTicket(long ticket) => !invalid && !parked && (ticket == 0 || ticket == Volatile.Read(ref focusSerial));
    internal long Ticket(WaylandWindow w)
    {
        lock (ui) return !invalid && !parked && w.IsAlive && ReferenceEquals(desiredFocus, w) ? focusSerial : 0;
    }
    // A drop is only authorized for the exact focused window of this live lease and epoch.
    // The host broker still re-checks its own approval and lease/generation before writing.
    internal bool DropPermit(WaylandWindow w, out WaylandDropPermit permit)
    {
        permit = default;
        lock (ui)
        {
            if (invalid || parked || relay == null || !w.IsAlive || !ReferenceEquals(relay, w.Relay)) return false;
            if (!ReferenceEquals(desiredFocus, w) || relay.Epoch == 0) return false;
            permit = new(InstanceId, RunId, relay.Epoch);
            return true;
        }
    }
    internal bool Focus(WaylandWindow w, bool enable)
    {
        Relay? target;
        long ticket;
        lock (ui)
        {
            if (invalid || parked || !w.IsAlive || !ReferenceEquals(relay, w.Relay)) return false;
            if (!enable && !ReferenceEquals(desiredFocus, w)) return true;
            if (enable && ReferenceEquals(desiredFocus, w)) return true;
            desiredFocus = enable ? w : null;
            ticket = Interlocked.Increment(ref focusSerial); target = relay;
        }
        return target!.Input(32, ticket, c => c.SetFocus(enable ? w : null, ticket));
    }
    internal bool Post(WaylandWindow w, bool needsFocus, int size, Action<Compositor, long> apply, Action? cancel = null)
    {
        long ticket = needsFocus ? Ticket(w) : 0;
        return (!needsFocus || ticket != 0) && w.IsAlive &&
            w.Relay.Input(size, ticket, c => { if (w.IsAlive) apply(c, ticket); else cancel?.Invoke(); }, cancel);
    }
}

public sealed class WaylandWindow
{
    readonly object gate = new();
    readonly ByteBudget budget;
    internal Relay Relay { get; }
    internal RelaySlot Slot { get; }
    internal uint Surface { get; }
    internal ulong Life { get; }
    volatile bool withdrawn;
    int textInputEnabled;
    SceneLayer[] layers = [];
    int width, height;
    long revision;
    string title = "Linux", appId = "";
    internal WaylandWindow(Relay relay, RelaySlot slot, uint surface, ulong life)
    { Relay = relay; Slot = slot; Surface = surface; Life = life; budget = relay.Staging; }
    public bool IsAlive => !withdrawn && Slot.Alive && !Relay.Stopped && Relay.Display.Valid;
    public bool IsFocused => Relay.Display.Ticket(this) != 0;
    public bool HasTextClipboard => IsAlive && (Relay.Features & Wire.Clipboard) != 0;
    public bool HasTextInput => IsAlive && (Relay.Features & Wire.TextInput) != 0;
    // True while the focused guest client has committed an enabled zwp_text_input_v3.
    // Only then can host IME text be delivered instead of raw key events.
    public bool TextInputEnabled => HasTextInput && Volatile.Read(ref textInputEnabled) != 0;
    internal void SetTextInputEnabled(bool value) => Volatile.Write(ref textInputEnabled, value ? 1 : 0);
    public string Title { get { lock (gate) return title; } }
    public string AppId { get { lock (gate) return appId; } }
    public long Revision => Volatile.Read(ref revision);

    internal void Metadata(string name, string id) { lock (gate) { if (title != name || appId != id) { title = name; appId = id; revision++; } } }
    internal void Publish(SceneLayer[] updated, int w, int h)
    {
        lock (gate)
        {
            if (!IsAlive) return;
            foreach (var l in updated) l.Pixels.AddRef();
            foreach (var l in layers) l.Pixels.Release();
            layers = updated; width = w; height = h; revision++;
        }
    }
    internal void Withdraw()
    {
        lock (gate)
        {
            withdrawn = true;
            foreach (var l in layers) l.Pixels.Release();
            layers = []; width = height = 0; revision++;
        }
        Relay.Display.Remove(this);
    }
    public WaylandScene? AcquireScene()
    {
        lock (gate)
        {
            if (!IsAlive || layers.Length == 0) return null;
            foreach (var l in layers) l.Pixels.AddRef();
            return new WaylandScene(layers, width, height, revision);
        }
    }
    internal IDisposable? ReservePresentationBytes(int bytes) => budget.TryReserve(bytes);
    public bool Focus(bool enable) => Relay.Display.Focus(this, enable);
    public bool Close() => Relay.Display.Post(this, false, 32, (c, _) => c.WindowClose(this));
    public bool Configure(int logicalWidth, int logicalHeight, int scale) =>
        logicalWidth is >= 0 and <= Wire.Dimension && logicalHeight is >= 0 and <= Wire.Dimension && scale is >= 1 and <= 8 &&
        Relay.Display.Post(this, false, 48, (c, _) => c.WindowSize(this, logicalWidth, logicalHeight, scale));
    public bool Pointer(double x, double y) => double.IsFinite(x) && double.IsFinite(y) &&
        Relay.Display.Post(this, true, 40, (c, t) => c.Pointer(this, x, y, t));
    public bool PointerLeave() => Relay.Display.Post(this, true, 32, (c, t) => c.PointerLeave(this, t));
    public bool Button(uint evdev, bool down) => evdev is >= 272 and <= 276 &&
        Relay.Display.Post(this, true, 32, (c, t) => c.Button(this, evdev, down, t));
    public bool Scroll(double horizontal, double vertical) => double.IsFinite(horizontal) && double.IsFinite(vertical) &&
        Relay.Display.Post(this, true, 40, (c, t) => c.Scroll(this, horizontal, vertical, t));
    // Precision-touchpad scrolling is a finger-source axis stream: no discrete notches and
    // an explicit axis_stop once the gesture idles. It carries the same checked wayland
    // pointer axis events as a wheel, never a raw touchpad or gesture protocol object.
    public bool ScrollFinger(double horizontal, double vertical) => double.IsFinite(horizontal) && double.IsFinite(vertical) &&
        Relay.Display.Post(this, true, 40, (c, t) => c.Scroll(this, horizontal, vertical, t, finger: true));
    public bool ScrollStop() => Relay.Display.Post(this, true, 40, (c, t) => c.ScrollStop(this, t));
    public bool Key(uint evdev, bool down) => evdev is > 0 and <= 255 &&
        Relay.Display.Post(this, true, 32, (c, t) => c.Key(this, evdev, down, t));
    // The Linux receive FD belongs to the application. Limit this backend's paste to
    // Linux PIPE_BUF so full, valid text can be written atomically after END or not at all.
    internal const int MaxAtomicPasteBytes = 4096;
    public bool PasteText(string text)
    {
        if (!HasTextClipboard || !IsFocused || text.Length > MaxAtomicPasteBytes || text.Contains('\0')) return false;
        byte[] bytes;
        try { if (Wire.Utf8.GetByteCount(text) > MaxAtomicPasteBytes) return false; bytes = Wire.Utf8.GetBytes(text); }
        catch (System.Text.EncoderFallbackException) { return false; }
        return Relay.Display.Post(this, true, bytes.Length + 32, (c, t) => c.Paste(this, t, bytes));
    }
    // Explicit user gesture only. The caller still checks focus and the lease again before
    // handing a returned value to the platform clipboard.
    public Task<string?> CopyTextAsync()
    {
        if (!HasTextClipboard || !IsFocused) return Task.FromResult<string?>(null);
        var tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!Relay.Display.Post(this, true, 32, (c, t) => c.Copy(this, t, tcs), () => tcs.TrySetResult(null))) tcs.TrySetResult(null);
        return tcs.Task;
    }
    // Host IME commit for a focused guest text input. The compositor answers with
    // zwp_text_input_v3.commit_string + done; raw printable keys are not injected instead.
    public bool CommitText(string text)
    {
        if (!TextInputEnabled || !IsFocused || text.Length == 0 || text.Contains('\0')) return false;
        byte[] bytes;
        try { bytes = Wire.Utf8.GetBytes(text); }
        catch (System.Text.EncoderFallbackException) { return false; }
        if (bytes.Length > Wire.TextBytes) return false;
        return Relay.Display.Post(this, true, bytes.Length + 32, (c, t) => c.CommitText(this, t, bytes));
    }
    public bool PreeditText(string? text)
    {
        if (!TextInputEnabled || !IsFocused) return false;
        byte[]? bytes = null;
        if (!string.IsNullOrEmpty(text))
        {
            if (text.Contains('\0')) return false;
            try { bytes = Wire.Utf8.GetBytes(text); }
            catch (System.Text.EncoderFallbackException) { return false; }
            if (bytes.Length > Wire.TextBytes) return false;
        }
        return Relay.Display.Post(this, true, (bytes?.Length ?? 0) + 32, (c, t) => c.Preedit(this, t, bytes));
    }
    // A drop permit is a snapshot of the current lease identity and relay epoch. It is
    // valid only while this window is alive, focused and the epoch is unchanged.
    public bool TryDropPermit(out WaylandDropPermit permit) => Relay.Display.DropPermit(this, out permit);
}

public readonly record struct WaylandDropPermit(string InstanceId, string RunId, ulong Epoch)
{
    public bool IsValid => WaylandPresentationChannel.IsIdentity(InstanceId) && WaylandPresentationChannel.IsIdentity(RunId) && Epoch != 0;
}

internal sealed class ByteBudget(int maximum)
{
    int used;
    internal IDisposable? TryReserve(int bytes)
    {
        if (bytes < 0) return null;
        int old;
        do { old = Volatile.Read(ref used); if (bytes > maximum - old) return null; }
        while (Interlocked.CompareExchange(ref used, old + bytes, old) != old);
        return new Debit(this, bytes);
    }
    sealed class Debit(ByteBudget owner, int bytes) : IDisposable
    {
        int remaining = bytes;
        public void Dispose() => Interlocked.Add(ref owner.used, -Interlocked.Exchange(ref remaining, 0));
    }
}

internal sealed class CpuPixels(IDisposable reservation, int width, int height, int stride, int bytes,
    bool opaque, SectionRange? range)
{
    int references = 1;
    internal readonly byte[]? Data = range == null ? GC.AllocateUninitializedArray<byte>(bytes) : null;
    internal SectionRange? Range { get; } = range;
    internal bool IsShared => Range != null;
    internal bool Opaque { get; } = opaque;
    internal int Width { get; } = width;
    internal int Height { get; } = height;
    internal int Stride { get; } = stride;
    internal void AddRef()
    {
        int old;
        do
        {
            old = Volatile.Read(ref references);
            ObjectDisposedException.ThrowIf(old <= 0, this);
        } while (Interlocked.CompareExchange(ref references, checked(old + 1), old) != old);
    }
    internal void Release()
    {
        if (Interlocked.Decrement(ref references) != 0) return;
        Range?.Return();
        reservation.Dispose();
    }
}

public sealed class SceneLayer
{
    internal CpuPixels Pixels { get; }
    internal SceneLayer(CpuPixels pixels, int x, int y, int scale) { Pixels = pixels; X = x; Y = y; Scale = scale; }
    public int X { get; }
    public int Y { get; }
    public int Scale { get; }
    public int PixelWidth => Pixels.Width;
    public int PixelHeight => Pixels.Height;
    internal void CopyRow(int row, nint destination, int rowBytes)
    {
        if ((uint)row >= (uint)PixelHeight || rowBytes < checked(PixelWidth * 4)) throw new ArgumentOutOfRangeException(nameof(row));
        // This pointer is owned by Avalonia's locked CPU bitmap, never a guest address.
        if (Pixels.Data is { } data) Marshal.Copy(data, row * Pixels.Stride, destination, PixelWidth * 4);
        else
        {
            var scratch = ArrayPool<byte>.Shared.Rent(PixelWidth * 4);
            try { ReadRow(row, scratch); Marshal.Copy(scratch, 0, destination, PixelWidth * 4); }
            finally { ArrayPool<byte>.Shared.Return(scratch, clearArray: true); }
        }
    }
    public void ReadRow(int row, Span<byte> destination)
    {
        if ((uint)row >= (uint)PixelHeight) throw new ArgumentOutOfRangeException(nameof(row));
        var target = destination[..checked(PixelWidth * 4)];
        int at = checked(row * Pixels.Stride);
        if (Pixels.Range is not { } range) { Pixels.Data.AsSpan(at, target.Length).CopyTo(target); return; }
        Pixels.AddRef(); // A retained SceneLayer must not read a recycled mapping after scene disposal.
        try { range.Read(at, target); }
        finally { Pixels.Release(); }
    }
}

public sealed class WaylandScene : IDisposable
{
    SceneLayer[]? layers;
    internal WaylandScene(SceneLayer[] layers, int width, int height, long revision)
    { this.layers = layers; Width = width; Height = height; Revision = revision; }
    public int Width { get; }
    public int Height { get; }
    public long Revision { get; }
    public ReadOnlySpan<SceneLayer> Layers => layers ?? throw new ObjectDisposedException(nameof(WaylandScene));
    public void Dispose()
    {
        var owned = Interlocked.Exchange(ref layers, null);
        if (owned != null) foreach (var item in owned) item.Pixels.Release();
    }
}
