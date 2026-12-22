// SPDX-License-Identifier: GPL-2.0-or-later
using static Chrix.Wayland.Wire;

namespace Chrix.Wayland;

internal sealed partial class Compositor
{
    Surface? focus, pointer;
    WaylandWindow? focusedWindow;
    long focusTicket;
    readonly HashSet<uint> keys = [], buttons = [];
    readonly Queue<uint> inputSerials = [];
    uint pointerEnter, locked;
    double pointerX, pointerY;

    internal void SetFocus(WaylandWindow? window, long ticket)
    {
        var next = window == null ? null : Find(window)?.WindowRoot(window);
        if (ReferenceEquals(next, focus) && focusTicket == ticket) return;
        if (focus is { } old)
        {
            LeavePointer();
            old.Client.KeyLeave(old);
            old.Client.TextInputLeave(old);
            old.Client.SelectionLost();
            if (!ReferenceEquals(old, next)) old.Client.Activate(old, false);
        }
        if (focusedWindow is { } previous) previous.SetTextInputEnabled(false);
        keys.Clear(); buttons.Clear(); locked = 0; inputSerials.Clear();
        focus = next; focusTicket = ticket; focusedWindow = next == null ? null : window;
        if (next != null)
        {
            next.Client.Activate(next, true);
            next.Client.KeyEnter(next, null);
            next.Client.TextInputEnter(next);
        }
    }
    uint InputSerial()
    {
        uint n = Serial(); inputSerials.Enqueue(n);
        if (inputSerials.Count > 64) inputSerials.Dequeue();
        return n;
    }
    bool Focused(WaylandWindow window, long ticket) =>
        ticket != 0 && ticket == focusTicket && ReferenceEquals(focusedWindow, window) && relay.Display.AcceptTicket(ticket);
    internal void Pointer(WaylandWindow window, double x, double y, long ticket)
    {
        if (!Focused(window, ticket) || focus?.Xdg == null) return;
        var c = focus.Client; var tree = c.Tree(focus.Xdg, c.Popups()).ToArray();
        Surface? to = null;
        for (int i = tree.Length - 1; i >= 0; i--)
        {
            var t = tree[i];
            if ((buttons.Count != 0 && ReferenceEquals(t.Surface, pointer)) || (buttons.Count == 0 && t.Surface.Hit(x - t.X, y - t.Y)))
            { to = t.Surface; pointerX = x - t.X; pointerY = y - t.Y; break; }
        }
        if (!ReferenceEquals(to, pointer))
        {
            LeavePointer(); pointer = to;
            if (to != null) { pointerEnter = InputSerial(); c.PointerEnter(to, pointerEnter, pointerX, pointerY); }
        }
        else if (to != null) c.Motion(pointerX, pointerY, ticket);
    }
    internal void PointerLeave(WaylandWindow window, long ticket) { if (Focused(window, ticket) && buttons.Count == 0) LeavePointer(); }
    void LeavePointer()
    {
        if (pointer != null) pointer.Client.PointerExit(pointer, buttons);
        pointer = null; pointerEnter = 0; buttons.Clear();
    }
    internal void Button(WaylandWindow window, uint evdev, bool down, long ticket)
    {
        if (!Focused(window, ticket) || pointer is not { Dead: false, Mapped: true }) return;
        if (down ? !buttons.Add(evdev) : !buttons.Remove(evdev)) return;
        pointer.Client.PointerButton(InputSerial(), evdev, down, ticket);
    }
    internal void Scroll(WaylandWindow window, double dx, double dy, long ticket, bool finger = false)
    {
        if (Focused(window, ticket) && pointer is { Dead: false, Mapped: true }) pointer.Client.Axis(dx, dy, ticket, finger);
    }
    internal void ScrollStop(WaylandWindow window, long ticket)
    {
        if (Focused(window, ticket) && pointer is { Dead: false, Mapped: true }) pointer.Client.AxisStop(ticket);
    }
    internal void Key(WaylandWindow window, uint evdev, bool down, long ticket)
    {
        if (!Focused(window, ticket) || focus == null) return;
        if (down ? !keys.Add(evdev) : !keys.Remove(evdev)) return;
        if (down && evdev == 58) locked ^= 2; // Caps Lock, standard XKB core mask
        if (down && evdev == 69) locked ^= 16;
        focus.Client.KeyChange(InputSerial(), evdev, down, ticket);
    }
    uint Depressed => (keys.Contains(42) || keys.Contains(54) ? 1u : 0u) |
        (keys.Contains(29) || keys.Contains(97) ? 4u : 0u) |
        (keys.Contains(56) || keys.Contains(100) ? 8u : 0u) |
        (keys.Contains(125) || keys.Contains(126) ? 64u : 0u);
    static int Fixed(double x) => (int)Math.Clamp(Math.Round(x * 256), int.MinValue, int.MaxValue);

    sealed partial class Client
    {
        readonly HashSet<uint> fingerAxes = [];
        // Uses the guest's normal xkeyboard-config rules (Alpine: xkeyboard-config).
        // XKB indices use evdev + 8 internally; wl_keyboard.key deliberately does not.
        static readonly byte[] Keymap = """
            xkb_keymap {
                xkb_keycodes { include "evdev+aliases(qwerty)" };
                xkb_types { include "complete" };
                xkb_compatibility { include "complete" };
                xkb_symbols { include "pc+us+inet(evdev)" };
            };
            """u8.ToArray().Concat(new byte[] { 0 }).ToArray();
        void Seat(Obj o)
        {
            Send(o, 0, w => w.U32(3)); // pointer + keyboard; no touch/global hooks
            if (o.Version >= 2) Send(o, 1, w => w.String("chrix-seat"));
        }
        void SeatRequest(Obj o, ushort op, ref Reader r)
        {
            if (op == 3) { Op(op, 3, o.Version, 5); r.EndWayland(); Delete(o); return; }
            Require(op <= 2);
            uint id = r.U32(); r.EndWayland();
            var piece = New(id, o.Version, op == 0 ? Kind.Pointer : op == 1 ? Kind.Keyboard : Kind.Touch);
            if (op == 1)
            {
                Send(piece, 0, w => { w.U32(1); w.U32((uint)Keymap.Length); }, FdKind.Keymap, inline: Keymap);
                if (piece.Version >= 4) Send(piece, 5, w => { w.I32(25); w.I32(600); });
                if (host.focus?.Client == this) KeyEnter(host.focus, piece);
            }
            else if (op == 0 && host.pointer?.Client == this) PointerEnter(host.pointer, host.pointerEnter, host.pointerX, host.pointerY, piece);
        }
        void PointerRequest(Obj o, ushort op, ref Reader r)
        {
            if (op == 1) { Op(op, 1, o.Version, 3); r.EndWayland(); Delete(o); return; }
            Op(op, 0); uint serial0 = r.U32(), surface = r.U32(); r.I32(); r.I32(); r.EndWayland();
            var cursor = surface == 0 ? null : State<Surface>(surface, Kind.Surface);
            if (host.pointer?.Client == this && serial0 == host.pointerEnter && cursor != null)
            { Require(cursor.Xdg == null && cursor.Sub == null); cursor.Cursor = true; }
            // P5 uses its native pointer shape; no OS-cursor takeover or global grab.
        }
        internal void Activate(Surface s, bool active)
        {
            if (s.Xdg is not { } x || x.Activated == active || !Slot.Alive) return;
            x.Activated = active;
            try { Configure(x); } catch (ClientError problem) { relay.KillClient(slot, problem.Status); }
        }
        internal void KeyEnter(Surface s, Obj? one)
        {
            uint seq = host.InputSerial();
            textSerial = seq;
            foreach (var o in one != null ? [one] : Of(Kind.Keyboard))
            {
                Send(o, 1, w => { w.U32(seq); w.U32(s.Object.Id); w.U32((uint)(4 * host.keys.Count)); foreach (uint key in host.keys) w.U32(key); }, ticket: host.focusTicket);
                Modifiers(o, seq, host.focusTicket);
            }
        }
        internal void KeyLeave(Surface s)
        {
            uint seq = host.Serial();
            foreach (var o in Of(Kind.Keyboard)) Send(o, 2, w => { w.U32(seq); w.U32(s.Object.Id); });
        }
        void Modifiers(Obj o, uint serial0, long ticket) =>
            Send(o, 4, w => { w.U32(serial0); w.U32(host.Depressed); w.U32(0); w.U32(host.locked); w.U32(0); }, ticket: ticket);
        internal void KeyChange(uint serial0, uint key, bool down, long ticket)
        {
            foreach (var o in Of(Kind.Keyboard))
            {
                Send(o, 3, w => { w.U32(serial0); w.U32(host.Time); w.U32(key); w.U32(down ? 1u : 0); }, ticket: ticket);
                Modifiers(o, serial0, ticket);
            }
        }
        void Frame(Obj o, long ticket = 0) { if (o.Version >= 5) Send(o, 5, ticket: ticket); }
        internal void PointerEnter(Surface s, uint serial0, double x, double y, Obj? one = null)
        {
            foreach (var o in one != null ? [one] : Of(Kind.Pointer))
            { Send(o, 0, w => { w.U32(serial0); w.U32(s.Object.Id); w.I32(Fixed(x)); w.I32(Fixed(y)); }, ticket: host.focusTicket); Frame(o, host.focusTicket); }
        }
        internal void PointerExit(Surface s, HashSet<uint> pressed)
        {
            uint seq = host.Serial();
            foreach (var o in Of(Kind.Pointer))
            {
                foreach (uint evdev in pressed)
                    Send(o, 3, w => { w.U32(seq); w.U32(host.Time); w.U32(evdev); w.U32(0); });
                if (o.Version >= 5) foreach (uint axis in fingerAxes.Order())
                    Send(o, 7, w => { w.U32(host.Time); w.U32(axis); });
                if (Exists(s.Object)) Send(o, 1, w => { w.U32(seq); w.U32(s.Object.Id); });
                Frame(o);
            }
            fingerAxes.Clear();
        }
        internal void Motion(double x, double y, long ticket)
        {
            foreach (var o in Of(Kind.Pointer))
            { Send(o, 2, w => { w.U32(host.Time); w.I32(Fixed(x)); w.I32(Fixed(y)); }, ticket: ticket); Frame(o, ticket); }
        }
        internal void PointerButton(uint serial0, uint evdev, bool down, long ticket)
        {
            foreach (var o in Of(Kind.Pointer))
            { Send(o, 3, w => { w.U32(serial0); w.U32(host.Time); w.U32(evdev); w.U32(down ? 1u : 0); }, ticket: ticket); Frame(o, ticket); }
        }
        internal void Axis(double dx, double dy, long ticket, bool finger = false)
        {
            foreach (var o in Of(Kind.Pointer))
            {
                if (dx == 0 && dy == 0) continue;
                if (o.Version >= 5) Send(o, 6, w => w.U32(finger ? 1u : 0u), ticket: ticket);
                Emit(0, dy); Emit(1, dx); Frame(o, ticket);
                void Emit(uint axis, double delta)
                {
                    if (delta == 0) return;
                    double bounded = Math.Clamp(delta, -32, 32);
                    Send(o, 4, w => { w.U32(host.Time); w.U32(axis); w.I32(Fixed(15 * bounded)); }, ticket: ticket);
                    if (o.Version < 5) return;
                    // axis_discrete follows the axis event it quantizes and only applies to a
                    // wheel. Finger scrolling accumulates stop events until the gesture ends.
                    if (finger) fingerAxes.Add(axis);
                    else if (Math.Abs(bounded) >= 1)
                        Send(o, 8, w => { w.U32(axis); w.I32((int)Math.Round(bounded)); }, ticket: ticket);
                }
            }
        }
        internal void AxisStop(long ticket)
        {
            foreach (var o in Of(Kind.Pointer))
            {
                if (o.Version < 5 || fingerAxes.Count == 0) continue;
                foreach (uint axis in fingerAxes.Order()) Send(o, 7, w => { w.U32(host.Time); w.U32(axis); }, ticket: ticket);
                Frame(o, ticket);
            }
            fingerAxes.Clear();
        }
    }
}
