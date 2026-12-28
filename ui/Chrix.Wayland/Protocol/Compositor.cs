// SPDX-License-Identifier: GPL-2.0-or-later
using static Chrix.Wayland.Wire;

namespace Chrix.Wayland;

// Single consumer per epoch. Nothing here runs in the broker's resource dispatch or
// Win32 UI thread. The only cross-thread outputs are bounded CWLD events and CPU scenes.
internal sealed partial class Compositor(Relay relay) : IDisposable
{
    readonly Relay relay = relay;
    readonly Dictionary<uint, Client> clients = [];
    long poolBytes;
    int readCount, transfers;
    uint serial;
    ulong windowLife;
    uint Serial() { if (++serial == 0) serial = 1; return serial; }
    uint Time => unchecked((uint)relay.Now);

    internal void Apply(RelaySlot slot, RequestKind kind, byte[] payload, SectionRead? section)
    {
        if (!clients.TryGetValue(slot.Id, out var c)) clients.Add(slot.Id, c = new Client(this, slot));
        try { c.Apply(kind, payload, section); }
        catch (ClientError e) { Fail(c, e.Status); }
        catch (InvalidWire) { Fail(c, Status.BadState); }
    }
    internal void Tick()
    {
        if (focus != null && !relay.Display.AcceptTicket(focusTicket)) SetFocus(null, 0);
        foreach (var c in clients.Values.ToArray())
        {
            if (!c.Slot.Alive) { Drop(c); continue; }
            try { c.Pump(); }
            catch (ClientError e) { Fail(c, e.Status); }
        }
    }
    void Fail(Client c, Status status) { relay.KillClient(c.Slot, status); Drop(c); }
    void Drop(Client c)
    {
        if (focus?.Client == c) SetFocus(null, 0);
        clients.Remove(c.Slot.Id); c.Dispose();
    }
    public void Dispose()
    {
        foreach (var c in clients.Values.ToArray()) Drop(c);
    }
    Client? Find(WaylandWindow w) => w.IsAlive && clients.TryGetValue(w.Slot.Id, out var c) &&
        ReferenceEquals(w.Relay, relay) ? c : null;
    internal void WindowClose(WaylandWindow w) => Find(w)?.Close(w);
    internal void WindowSize(WaylandWindow w, int width, int height, int scale)
    {
        if (Find(w) is not { } c) return;
        try { c.Resize(w, width, height, scale); }
        catch (ClientError problem) { Fail(c, problem.Status); }
    }

    enum Kind { Display, Registry, Callback, Compositor, Subcompositor, Subsurface, Surface, Region,
        Shm, Pool, Buffer, Output, Seat, Pointer, Keyboard, Touch, Shell, Positioner, XdgSurface,
        Toplevel, Popup, DataManager, DataDevice, DataSource, DataOffer, TextInputManager, TextInput }
    sealed record Global(uint Name, string Interface, uint Version, Kind Kind, uint Feature = Software);
    static readonly Global[] globals =
    [
        new(1,"wl_compositor",4,Kind.Compositor), new(2,"wl_subcompositor",1,Kind.Subcompositor),
        new(3,"wl_shm",1,Kind.Shm), new(4,"wl_output",3,Kind.Output), new(5,"wl_seat",7,Kind.Seat),
        new(6,"xdg_wm_base",3,Kind.Shell), new(7,"wl_data_device_manager",3,Kind.DataManager,Clipboard),
        new(8,"zwp_text_input_manager_v3",1,Kind.TextInputManager,TextInput)
    ];
    sealed record Obj(uint Id, uint Version, Kind Kind, object? Data = null);
    sealed partial class Client(Compositor host, RelaySlot slot) : IDisposable
    {
        internal RelaySlot Slot => slot;
        readonly Dictionary<uint, Obj> objects = new() { [1] = new(1, 1, Kind.Display) };
        readonly Relay relay = host.relay;
        uint serverId = 0xfeffffff;
        int outputWidth = 1024, outputHeight = 768, outputScale = 1;
        bool disposed;

        Obj New(uint id, uint version, Kind kind, object? data = null)
        {
            Require(id is > 1 and < 0xff000000 && !objects.ContainsKey(id));
            Require(objects.Count < Objects, Status.Limit);
            var o = new Obj(id, version, kind, data); objects.Add(id, o); return o;
        }
        Obj ServerObject(uint version, Kind kind, object data)
        {
            Require(serverId < uint.MaxValue && objects.Count < Objects, Status.Limit);
            var o = new Obj(++serverId, version, kind, data); objects.Add(o.Id, o); return o;
        }
        Obj Ref(uint id, Kind kind)
        {
            if (!objects.TryGetValue(id, out var o) || o.Kind != kind) throw new ClientError(Status.BadState);
            return o;
        }
        T State<T>(uint id, Kind kind) where T : class => (T)Ref(id, kind).Data!;
        Obj[] Of(Kind kind) => objects.Values.Where(o => o.Kind == kind).ToArray();
        void Delete(Obj o)
        {
            if (!objects.Remove(o.Id)) return;
            if (o.Id < 0xff000000) Send(objects[1], 1, w => w.U32(o.Id)); // wl_display.delete_id
        }
        bool Exists(Obj o) => objects.TryGetValue(o.Id, out var current) && ReferenceEquals(current, o);
        void Send(Obj o, ushort opcode, Action<Writer>? args = null, FdKind fd = FdKind.None, uint reference = 0,
            byte[]? inline = null, Delivery? delivery = null, long ticket = 0)
        {
            if (disposed || !slot.Alive || relay.Stopped) return;
            var native = new Writer(); args?.Invoke(native);
            int n = 8 + native.Length;
            var w = new Writer(8 + n + (fd == FdKind.None ? 0 : 12 + (inline?.Length ?? 0)));
            w.U32((uint)n); w.U16((ushort)(fd == FdKind.None ? 0 : 1)); w.U16(0);
            w.U32(o.Id); w.U32(((uint)n << 16) | opcode); w.Bytes(native.Span);
            if (fd != FdKind.None)
            {
                w.U16((ushort)fd); w.U16(0); w.U32(reference); w.U32((uint)(inline?.Length ?? 0));
                if (inline != null) w.Bytes(inline);
            }
            relay.Event(slot, EventKind.Wayland, w.Array(), delivery, ticket);
        }
        static void Op(ushort op, ushort expected, uint version = 1, uint since = 1) => Require(op == expected && version >= since);

        internal void Apply(RequestKind kind, byte[] payload, SectionRead? section)
        {
            var r = new Reader(payload);
            if (kind == RequestKind.PixelData)
            {
                var bytes = Pixel(ref r, out uint id, out var status, section);
                Pixels(id, status, bytes, section); return;
            }
            if (kind == RequestKind.ClipboardData) { var bytes = Clip(ref r, out uint id, out int offset, out ushort flag); ReceiveClip(id, offset, flag, bytes); return; }
            var message = Wire.Wayland(ref r, out var fd, out var reference);
            var args = new Reader(message);
            uint id0 = args.U32(); ushort op = (ushort)args.U32();
            if (!objects.TryGetValue(id0, out var o)) throw new ClientError(Status.BadState);
            var expected = o.Kind == Kind.Shm && op == 0 ? FdKind.ShmPool :
                o.Kind == Kind.DataOffer && op == 1 ? FdKind.ClipboardSink : FdKind.None;
            Require(expected == fd);
            switch (o.Kind)
            {
                case Kind.Display:
                    if (op == 0)
                    {
                        uint id = args.U32(); args.EndWayland();
                        var callback = New(id, 1, Kind.Callback);
                        Send(callback, 0, w => w.U32(host.Serial())); Delete(callback);
                    }
                    else
                    {
                        Op(op, 1); uint id = args.U32(); args.EndWayland();
                        var registry = New(id, 1, Kind.Registry);
                        foreach (var g in globals.Where(g => (relay.Features & g.Feature) != 0))
                            Send(registry, 0, w => { w.U32(g.Name); w.String(g.Interface); w.U32(g.Version); });
                    }
                    break;
                case Kind.Registry:
                    Op(op, 0); uint name = args.U32(); string iface = args.String(); uint version = args.U32(), newId = args.U32(); args.EndWayland();
                    var global = globals.FirstOrDefault(g => g.Name == name && g.Interface == iface && (relay.Features & g.Feature) != 0);
                    if (global == null || version == 0 || version > global.Version) throw new ClientError(Status.BadState);
                    var bound = New(newId, version, global.Kind);
                    if (bound.Kind == Kind.Shm) { Send(bound, 0, w => w.U32(0)); Send(bound, 0, w => w.U32(1)); }
                    else if (bound.Kind == Kind.Output) Output(bound, true);
                    else if (bound.Kind == Kind.Seat) Seat(bound);
                    break;
                case Kind.Compositor:
                    Require(op <= 1); uint created = args.U32(); args.EndWayland();
                    if (op == 0) { var s = new Surface(this); s.Object = New(created, o.Version, Kind.Surface, s); }
                    else New(created, 1, Kind.Region, new Region());
                    break;
                case Kind.Subcompositor: Subcomp(o, op, ref args); break;
                case Kind.Subsurface: SubRequest(o, op, ref args); break;
                case Kind.Surface: SurfaceRequest(o, op, ref args); break;
                case Kind.Region: RegionRequest(o, op, ref args); break;
                case Kind.Shm:
                    Op(op, 0); uint poolObject = args.U32(); int size = args.I32(); args.EndWayland();
                    CreatePool(poolObject, reference, size); break;
                case Kind.Pool: PoolRequest(o, op, ref args); break;
                case Kind.Buffer:
                    Op(op, 0); args.EndWayland(); Delete(o); Unref((Buffer)o.Data!); break;
                case Kind.Output: Op(op, 0, o.Version, 3); args.EndWayland(); Delete(o); break;
                case Kind.Seat: SeatRequest(o, op, ref args); break;
                case Kind.Pointer: PointerRequest(o, op, ref args); break;
                case Kind.Keyboard or Kind.Touch: Op(op, 0, o.Version, 3); args.EndWayland(); Delete(o); break;
                case Kind.Shell: Shell(o, op, ref args); break;
                case Kind.Positioner: PositionerRequest(o, op, ref args); break;
                case Kind.XdgSurface: XdgRequest(o, op, ref args); break;
                case Kind.Toplevel: ToplevelRequest(o, op, ref args); break;
                case Kind.Popup: PopupRequest(o, op, ref args); break;
                case Kind.DataManager or Kind.DataDevice or Kind.DataSource or Kind.DataOffer:
                    DataDeviceRequest(o, op, ref args, reference); break;
                case Kind.TextInputManager: TextInputManagerRequest(o, op, ref args); break;
                case Kind.TextInput: TextInputRequest(o, op, ref args); break;
                default: throw new ClientError(Status.BadState);
            }
            args.EndWayland();
        }

        void Output(Obj o, bool geometry)
        {
            if (geometry) Send(o, 0, w =>
            {
                w.I32(0); w.I32(0); w.I32(0); w.I32(0); w.I32(0);
                w.String("Chrix"); w.String("Software display"); w.I32(0);
            });
            Send(o, 1, w => { w.U32(3); w.I32(outputWidth * outputScale); w.I32(outputHeight * outputScale); w.I32(60000); });
            if (o.Version >= 2) { Send(o, 3, w => w.I32(outputScale)); Send(o, 2); }
            if (geometry)
                foreach (var s in Of(Kind.Surface).Select(x => (Surface)x.Data!).Where(s => s.Mapped))
                    Send(s.Object, 0, w => w.U32(o.Id));
        }
        void EnterOutput(Surface s, bool enter)
        {
            if (s.Mapped == enter) return;
            s.Mapped = enter;
            foreach (var o in Of(Kind.Output)) Send(s.Object, (ushort)(enter ? 0 : 1), w => w.U32(o.Id));
        }
        internal void Close(WaylandWindow window)
        {
            if (WindowRoot(window) is { Xdg.Role: { } role }) Send(role, 1); // xdg_toplevel.close, not clientClosed
        }
        internal void Resize(WaylandWindow window, int width, int height, int scale)
        {
            if (WindowRoot(window) is not { Xdg: { } xdg }) return;
            if (width > 0 && height > 0 && (width != outputWidth || height != outputHeight || scale != outputScale))
            {
                outputWidth = width; outputHeight = height; outputScale = scale;
                foreach (var o in Of(Kind.Output)) Output(o, false);
            }
            xdg.TargetWidth = width; xdg.TargetHeight = height; Configure(xdg);
        }
        internal Surface? WindowRoot(WaylandWindow w) => objects.TryGetValue(w.Surface, out var o) &&
            o.Data is Surface s && ReferenceEquals(s.Xdg?.Window, w) ? s : null;

        internal void Pump()
        {
            PumpClips(); PumpCommits();
        }
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            ClearClips(); ClearCommits();
            foreach (var s in Of(Kind.Surface).Select(o => (Surface)o.Data!)) DestroySurface(s);
            foreach (var p in pools.Values) host.poolBytes -= p.Size;
            pools.Clear(); objects.Clear();
        }
    }
}
