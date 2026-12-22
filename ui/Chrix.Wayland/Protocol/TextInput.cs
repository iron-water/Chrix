// SPDX-License-Identifier: GPL-2.0-or-later
using static Chrix.Wayland.Wire;

namespace Chrix.Wayland;

// zwp_text_input_v3 (negotiated textInputV3 feature bit). The host compositor implements
// the protocol state machine: focus enter/leave, the pending client state, done(serial)
// and host IME preedit/commit injection for the focused, enabled guest text input only.
// Guest text is passed through as text; it never becomes host chrome or authority.
internal sealed partial class Compositor
{
    internal void CommitText(WaylandWindow w, long ticket, byte[] utf8)
    {
        if (!Focused(w, ticket) || Find(w) is not { } c) return;
        try { c.TextCommit(ticket, utf8); }
        catch (ClientError problem) { Fail(c, problem.Status); }
    }
    internal void Preedit(WaylandWindow w, long ticket, byte[]? utf8)
    {
        if (!Focused(w, ticket) || Find(w) is not { } c) return;
        try { c.TextPreedit(ticket, utf8); }
        catch (ClientError problem) { Fail(c, problem.Status); }
    }

    sealed class TextInputState
    {
        internal bool PendingEnabled, Enabled;
    }

    sealed partial class Client
    {
        uint textSerial;

        void TextInputManagerRequest(Obj o, ushort op, ref Reader r)
        {
            if (op == 0) { r.EndWayland(); Delete(o); return; }
            Op(op, 1); uint id = r.U32(); Ref(r.U32(), Kind.Seat); r.EndWayland();
            Require(Of(Kind.TextInput).Length < TextInputs, Status.Limit);
            var created = New(id, 1, Kind.TextInput, new TextInputState());
            // A text input created while its client already owns keyboard focus still needs
            // the enter event that tells it which surface it is associated with.
            if (host.focus?.Client == this && host.focus is { } focused) Send(created, 0, w => w.U32(focused.Object.Id));
        }
        void TextInputRequest(Obj o, ushort op, ref Reader r)
        {
            var s = (TextInputState)o.Data!;
            switch (op)
            {
                case 0:
                    r.EndWayland();
                    if (s.Enabled) { s.Enabled = false; RefreshTextInputEnabled(); }
                    Delete(o); break;
                case 1: r.EndWayland(); s.PendingEnabled = true; break;
                case 2: r.EndWayland(); s.PendingEnabled = false; break;
                case 3:
                    string text = r.String(); uint begin = r.U32(), end = r.U32(); r.EndWayland();
                    int bytes = Utf8.GetByteCount(text);
                    Require(bytes <= TextBytes && begin <= end && end <= (uint)bytes);
                    break;
                case 4: Require(r.U32() <= 3); r.EndWayland(); break;
                case 5:
                    uint hint = r.U32(), purpose = r.U32(); r.EndWayland();
                    Require((hint & ~0x7ffU) == 0 && purpose <= 13); break;
                case 6:
                    r.I32(); r.I32(); int width = r.I32(), height = r.I32(); r.EndWayland();
                    Require(width is >= 0 and <= Dimension && height is >= 0 and <= Dimension); break;
                case 7:
                    r.EndWayland(); s.Enabled = s.PendingEnabled;
                    RefreshTextInputEnabled();
                    // done replies to every commit; its serial is the last seat enter serial.
                    if (host.focus?.Client == this) Send(o, 5, w => w.U32(textSerial));
                    break;
                default: throw new ClientError(Status.BadState);
            }
        }
        void RefreshTextInputEnabled()
        {
            if (host.focus?.Client != this) return;
            bool enabled = false;
            foreach (var o in Of(Kind.TextInput)) if (((TextInputState)o.Data!).Enabled) enabled = true;
            host.focusedWindow?.SetTextInputEnabled(enabled);
        }
        internal void TextInputEnter(Surface s)
        {
            foreach (var o in Of(Kind.TextInput)) Send(o, 0, w => w.U32(s.Object.Id));
            RefreshTextInputEnabled();
        }
        internal void TextInputLeave(Surface s)
        {
            foreach (var o in Of(Kind.TextInput))
            {
                var st = (TextInputState)o.Data!;
                Send(o, 1, w => w.U32(s.Object.Id));
                st.Enabled = st.PendingEnabled = false;
            }
        }
        internal void TextCommit(long ticket, byte[] utf8)
        {
            string text = Utf8.GetString(utf8);
            foreach (var o in Of(Kind.TextInput))
            {
                if (!((TextInputState)o.Data!).Enabled) continue;
                Send(o, 2, w => { w.U32(0); w.I32(0); w.I32(0); }, ticket: ticket); // clear preedit_string(null)
                Send(o, 3, w => w.String(text), ticket: ticket);                    // commit_string(text)
                Send(o, 5, w => w.U32(textSerial), ticket: ticket);                 // done(serial)
            }
        }
        internal void TextPreedit(long ticket, byte[]? utf8)
        {
            foreach (var o in Of(Kind.TextInput))
            {
                if (!((TextInputState)o.Data!).Enabled) continue;
                if (utf8 == null) Send(o, 2, w => { w.U32(0); w.I32(0); w.I32(0); }, ticket: ticket);
                else
                {
                    string text = Utf8.GetString(utf8);
                    int end = utf8.Length;
                    Send(o, 2, w => { w.String(text); w.I32(end); w.I32(end); }, ticket: ticket);
                }
                Send(o, 5, w => w.U32(textSerial), ticket: ticket);
            }
        }
    }
}
