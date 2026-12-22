// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using static Chrix.Wayland.Wire;

namespace Chrix.Wayland;

internal sealed partial class Compositor
{
    internal void Paste(WaylandWindow w, long ticket, byte[] utf8)
    {
        if (!Focused(w, ticket) || Find(w) is not { } c) return;
        try { c.OfferText(w, ticket, utf8); }
        catch (ClientError problem) { Fail(c, problem.Status); }
    }
    internal void Copy(WaylandWindow w, long ticket, TaskCompletionSource<string?> result)
    {
        if (!Focused(w, ticket) || Find(w) is not { } c || !c.RequestCopy(w, ticket, result)) result.TrySetResult(null);
    }

    sealed class Source
    {
        internal Obj Object = null!;
        internal readonly HashSet<string> TextMimes = new(StringComparer.Ordinal);
        internal bool Used, DragActions;
    }
    sealed class Offer(WaylandWindow w, long ticket, byte[] data)
    {
        internal readonly WaylandWindow Window = w;
        internal readonly long Ticket = ticket;
        internal byte[]? Text = data;
    }
    sealed record ClipIn(uint Id, long Ticket, Source Source, Delivery Delivery, long Created, TaskCompletionSource<string?> Result)
    {
        internal readonly MemoryStream Text = new();
    }
    sealed class ClipOut(uint id, long ticket, byte[] text, long started)
    {
        internal readonly uint Id = id;
        internal readonly long Ticket = ticket, Started = started;
        internal readonly byte[] Text = text;
        internal int At, Pending;
        internal bool Ending;
        internal Delivery? Delivery;
    }

    sealed partial class Client
    {
        Source? selection;
        uint sourceHigh, sinkHigh;
        ClipIn? inbound;
        ClipOut? outbound;

        void DataDeviceRequest(Obj o, ushort op, ref Reader r, uint fd)
        {
            Require((relay.Features & Clipboard) != 0, Status.Unsupported);
            switch (o.Kind)
            {
                case Kind.DataManager:
                    if (op == 0)
                    {
                        uint id = r.U32(); r.EndWayland(); var source = new Source();
                        source.Object = New(id, o.Version, Kind.DataSource, source);
                    }
                    else { Op(op, 1); uint id = r.U32(); Ref(r.U32(), Kind.Seat); r.EndWayland(); New(id, o.Version, Kind.DataDevice); }
                    break;
                case Kind.DataSource:
                    var src = (Source)o.Data!;
                    if (op == 0)
                    {
                        string mime = r.String(); r.EndWayland(); Require(!src.Used);
                        if (TextMime(mime)) src.TextMimes.Add(mime); // ignore non-text offers, never request them
                    }
                    else if (op == 1)
                    {
                        r.EndWayland(); if (selection == src) selection = null;
                        if (inbound?.Source == src) EndInbound(null); Delete(o);
                    }
                    else { Op(op, 2, o.Version, 3); uint action = r.U32(); r.EndWayland(); Require((action & ~7U) == 0 && !src.Used && !src.DragActions); src.DragActions = true; }
                    break;
                case Kind.DataDevice:
                    if (op == 0)
                    {
                        uint source = r.U32(); Ref(r.U32(), Kind.Surface); uint icon = r.U32(); r.U32(); r.EndWayland();
                        if (icon != 0) Ref(icon, Kind.Surface);
                        // V1 has no DnD target, and is not a grant to materialize any files.
                        if (source != 0)
                        {
                            var drag = State<Source>(source, Kind.DataSource); Require(!drag.Used);
                            drag.Used = true; Send(drag.Object, 2); // cancelled
                        }
                    }
                    else if (op == 1)
                    {
                        uint id = r.U32(), serial0 = r.U32(); r.EndWayland();
                        var source = id == 0 ? null : State<Source>(id, Kind.DataSource);
                        if (host.focus?.Client != this || !relay.Display.AcceptTicket(host.focusTicket) || !host.inputSerials.Contains(serial0))
                        {
                            if (source != null && !source.Used) { source.Used = true; Send(source.Object, 2); }
                            return;
                        }
                        if (ReferenceEquals(selection, source)) return;
                        if (source != null) { Require(!source.Used && !source.DragActions); source.Used = true; }
                        if (selection != null) Send(selection.Object, 2);
                        selection = source;
                        EndInbound(null);
                    }
                    else { Op(op, 2, o.Version, 2); r.EndWayland(); Delete(o); }
                    break;
                case Kind.DataOffer:
                    var offer = (Offer)o.Data!;
                    if (op == 0) { r.U32(); r.String(nullable: true); }
                    else if (op == 1)
                    {
                        string mime = r.String(); r.EndWayland();
                        Require(sinkHigh != uint.MaxValue && fd == sinkHigh + 1); sinkHigh = fd;
                        if (offer.Text == null || !TextMime(mime) || !host.Focused(offer.Window, offer.Ticket) ||
                            outbound != null || host.transfers >= Transfers) EmitClip(fd, 0, 2, []);
                        else { outbound = new(fd, offer.Ticket, offer.Text, relay.Now); host.transfers++; }
                    }
                    else if (op == 2) { r.EndWayland(); offer.Text = null; Delete(o); }
                    else if (op == 4)
                    {
                        Require(o.Version >= 3); uint mask = r.U32(), preferred = r.U32();
                        Require((mask & ~7U) == 0 && preferred is 0 or 1 or 2 or 4 && (preferred & ~mask) == 0);
                    }
                    else throw new ClientError(Status.BadState); // finish is only valid for DnD
                    break;
                default: throw new ClientError(Status.BadState);
            }
        }

        internal void OfferText(WaylandWindow w, long ticket, byte[] utf8)
        {
            InvalidateOffers();
            foreach (var device in Of(Kind.DataDevice))
            {
                var o = ServerObject(device.Version, Kind.DataOffer, new Offer(w, ticket, utf8));
                Send(device, 0, b => b.U32(o.Id)); // data_offer new_id then MIME list then selection
                Send(o, 0, b => b.String("text/plain;charset=utf-8"));
                Send(o, 0, b => b.String("text/plain"));
                Send(device, 5, b => b.U32(o.Id));
            }
        }
        internal bool RequestCopy(WaylandWindow w, long ticket, TaskCompletionSource<string?> result)
        {
            if (!host.Focused(w, ticket) || selection is not { TextMimes.Count: > 0 } src ||
                inbound != null || sourceHigh == uint.MaxValue || host.transfers >= Transfers) return false;
            var delivery = new Delivery(); uint id = ++sourceHigh;
            inbound = new(id, ticket, src, delivery, relay.Now, result); host.transfers++;
            string mime = src.TextMimes.Contains("text/plain;charset=utf-8") ? "text/plain;charset=utf-8" : "text/plain";
            Send(src.Object, 1, b => b.String(mime), FdKind.ClipboardSource, id, delivery: delivery, ticket: ticket);
            return true;
        }
        void ReceiveClip(uint id, int at, ushort flag, ReadOnlySpan<byte> bytes)
        {
            Require(id <= sourceHigh);
            if (inbound is not { } clip || clip.Id != id) return; // structurally valid late fragments
            long sent = Volatile.Read(ref clip.Delivery.SentAt);
            if (!relay.Display.AcceptTicket(clip.Ticket) || sent < 0 || relay.Now - sent >= Wire.Timeout)
            { EndInbound(null); return; }
            Require(clip.Text.Length == at);
            if (flag == 0) { clip.Text.Write(bytes); return; }
            if (flag == 2) { EndInbound(null); return; }
            var data = clip.Text.GetBuffer().AsSpan(0, (int)clip.Text.Length);
            try { EndInbound(data.Contains((byte)0) ? null : Utf8.GetString(data)); }
            catch (DecoderFallbackException) { EndInbound(null); }
        }
        void EmitClip(uint id, int offset, ushort flag, ReadOnlySpan<byte> bytes, Delivery? delivery = null, long ticket = 0)
        {
            var w = new Writer(16 + bytes.Length);
            w.U32(id); w.U32((uint)offset); w.U16(flag); w.U16(0); w.U32((uint)bytes.Length); w.Bytes(bytes);
            relay.Event(slot, EventKind.ClipboardData, w.Array(), delivery, ticket);
        }
        void PumpClips()
        {
            var now = relay.Now;
            if (inbound is { } clip)
            {
                long sent = Volatile.Read(ref clip.Delivery.SentAt);
                if (!relay.Display.AcceptTicket(clip.Ticket) || now - (sent >= 0 ? sent : clip.Created) >= Wire.Timeout) EndInbound(null);
            }
            if (outbound is not { } output) return;
            if (output.Delivery != null && Volatile.Read(ref output.Delivery.SentAt) >= 0)
            {
                output.At += output.Pending; output.Delivery = null;
                if (output.Ending) { EndOutbound(false); return; }
            }
            if (!relay.Display.AcceptTicket(output.Ticket) || now - output.Started >= Wire.Timeout)
            { EndOutbound(true); return; }
            if (output.Delivery != null) return;
            int n = Math.Min(ClipboardChunk, output.Text.Length - output.At);
            output.Pending = n; output.Ending = n == 0; output.Delivery = new Delivery();
            EmitClip(output.Id, output.At, (ushort)(n == 0 ? 1 : 0), output.Text.AsSpan(output.At, n), output.Delivery, output.Ticket);
        }
        void InvalidateOffers() { foreach (var o in Of(Kind.DataOffer)) ((Offer)o.Data!).Text = null; }
        internal void SelectionLost()
        {
            InvalidateOffers(); EndInbound(null); EndOutbound(true);
            if (selection is { } src) { Send(src.Object, 2); selection = null; }
            foreach (var dev in Of(Kind.DataDevice)) Send(dev, 5, w => w.U32(0));
        }
        void EndInbound(string? value)
        {
            if (inbound is not { } clip) return;
            inbound = null; host.transfers--;
            // An untransmitted descriptor was only a reservation, not an on-wire ID.
            // There is at most one inbound offer; no later ID can have been published.
            if (!relay.CancelDelivery(clip.Delivery)) sourceHigh--;
            clip.Text.Dispose(); clip.Result.TrySetResult(value);
        }
        void EndOutbound(bool cancel)
        {
            if (outbound is not { } clip) return;
            outbound = null; host.transfers--;
            if (cancel && Slot.Alive)
            {
                // Atomically take back an unsent fragment. If the poll won, offset includes
                // the fragment, or the transfer has already been committed by end.
                bool delivered = clip.Delivery != null && relay.CancelDelivery(clip.Delivery);
                if (!(clip.Ending && delivered)) EmitClip(clip.Id, clip.At + (delivered ? clip.Pending : 0), 2, []);
            }
        }
        void ClearClips() { EndInbound(null); EndOutbound(false); }
    }
}
