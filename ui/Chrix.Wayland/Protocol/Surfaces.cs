// SPDX-License-Identifier: GPL-2.0-or-later
using static Chrix.Wayland.Wire;

namespace Chrix.Wayland;

internal sealed partial class Compositor
{
    sealed record RegionRule(int X, int Y, int Width, int Height, bool Add)
    {
        internal bool Contains(double x, double y) => x >= X && x < (long)X + Width && y >= Y && y < (long)Y + Height;
    }
    sealed class Region { internal readonly List<RegionRule> Rules = []; }
    sealed class Pool(uint id, int size)
    {
        internal readonly uint Id = id;
        internal int Size = size, Refs = 1;
    }
    sealed class Buffer(Pool p, int offset, int width, int height, int stride, uint format, int bytes)
    {
        internal readonly Pool Pool = p;
        internal readonly int Offset = offset, Width = width, Height = height, Stride = stride, Bytes = bytes;
        internal readonly uint Format = format;
        internal Obj Object = null!;
        internal int Refs = 1, Uses;
    }
    sealed class Update
    {
        internal bool Attach, SetInput;
        internal Buffer? Buffer;
        internal int? Scale;
        internal RegionRule[]? Input;
        internal RegionRule? Geometry;
        internal readonly List<Obj> Frames = [];
    }
    sealed class Surface(Client client)
    {
        internal readonly Client Client = client;
        internal Obj Object = null!;
        internal Update Pending = new();
        internal Update? Cache;
        internal Sub? Sub;
        internal Xdg? Xdg;
        internal bool Dead, Mapped, Cursor;
        internal int Scale = 1;
        internal RegionRule[]? Input;
        internal Buffer? Current;
        internal CpuPixels? Pixels;
        internal readonly List<Sub> Children = [];
        internal Placement[] Stacking = [];
        internal bool Hit(double x, double y)
        {
            if (Pixels == null || x < 0 || y < 0 || x >= (double)Pixels.Width / Scale || y >= (double)Pixels.Height / Scale) return false;
            if (Input == null) return true;
            bool inside = false;
            foreach (var r in Input) if (r.Contains(x, y)) inside = r.Add;
            return inside;
        }
    }
    sealed class Sub(Surface surface, Surface parent)
    {
        internal readonly Surface Surface = surface, Parent = parent;
        internal bool Sync = true, Below;
        internal int X, Y;
    }
    sealed record Placement(Sub Sub, int X, int Y, bool Below);
    sealed class Edit(Surface surface, Update update, Placement[] children)
    {
        internal readonly Surface Surface = surface;
        internal readonly Update Update = update;
        internal readonly Placement[] Children = children;
        internal Buffer? Reading;
        internal CpuPixels? Pixels;
        internal int Next, InFlight;
    }
    sealed class Batch { internal readonly List<Edit> Edits = []; internal int Nodes; internal bool Started; }
    sealed record Read(Edit Edit, int At, int Length, Delivery Delivery);

    sealed class Positioner
    {
        internal int Width, Height, Ax, Ay, Aw, Ah, Ox, Oy;
        internal uint Anchor, Gravity;
        internal (int X, int Y, int W, int H) Position()
        {
            Require(Width > 0 && Height > 0 && Aw > 0 && Ah > 0);
            long x = Ax + (Anchor is 3 or 5 or 7 ? 0L : Anchor is 4 or 6 or 8 ? Aw : Aw / 2L);
            long y = Ay + (Anchor is 1 or 5 or 6 ? 0L : Anchor is 2 or 7 or 8 ? Ah : Ah / 2L);
            x += Ox - (Gravity is 3 or 5 or 7 ? Width : Gravity is 4 or 6 or 8 ? 0L : Width / 2L);
            y += Oy - (Gravity is 1 or 5 or 6 ? Height : Gravity is 2 or 7 or 8 ? 0L : Height / 2L);
            return ((int)Math.Clamp(x, -32768, 32768), (int)Math.Clamp(y, -32768, 32768), Width, Height);
        }
    }
    sealed class Xdg(Surface surface, Obj shell)
    {
        internal readonly Surface Surface = surface;
        internal readonly Obj Shell = shell;
        internal Obj Object = null!;
        internal Obj? Role;
        internal Xdg? Parent;
        internal WaylandWindow? Window;
        internal RegionRule? Geometry;
        internal string Title = "Linux", AppId = "";
        internal bool Configured, Acked, Activated, Maximized, Fullscreen;
        internal int TargetWidth, TargetHeight;
        internal (int X, int Y, int W, int H) Position;
        internal readonly List<uint> Offers = [];
    }

    sealed partial class Client
    {
        readonly Dictionary<uint, Pool> pools = [];
        readonly Queue<Batch> commits = [];
        readonly Dictionary<uint, Read> reads = [];
        uint poolTop, readTop;
        int queuedSceneNodes;

        void CreatePool(uint obj, uint id, int size)
        {
            Require(poolTop != uint.MaxValue && id == poolTop + 1);
            Require(size is > 0 and <= PoolBytes, Status.BadBuffer);
            Require(pools.Count < Pools && size <= PoolBudget - host.poolBytes, Status.Limit);
            var p = new Pool(id, size);
            New(obj, 1, Kind.Pool, p); pools.Add(id, p); poolTop = id; host.poolBytes += size;
        }
        void PoolRequest(Obj o, ushort op, ref Reader r)
        {
            var p = (Pool)o.Data!;
            switch (op)
            {
                case 0:
                    uint id = r.U32(); int off = r.I32(), w = r.I32(), h = r.I32(), stride = r.I32(); uint format = r.U32(); r.EndWayland();
                    var b = new Buffer(p, off, w, h, stride, format, BufferSpan(p.Size, off, w, h, stride, format));
                    b.Object = New(id, 1, Kind.Buffer, b); p.Refs++; break;
                case 1: r.EndWayland(); Delete(o); Unref(p); break;
                case 2:
                    int size = r.I32(); r.EndWayland(); Require(size > p.Size && size <= PoolBytes, Status.BadBuffer);
                    Require(size - p.Size <= PoolBudget - host.poolBytes, Status.Limit);
                    host.poolBytes += size - p.Size; p.Size = size; break;
                default: throw new ClientError(Status.BadState);
            }
        }
        void Unref(Buffer b) { if (--b.Refs == 0) Unref(b.Pool); }
        void Unref(Pool p)
        {
            if (--p.Refs != 0) return;
            pools.Remove(p.Id); host.poolBytes -= p.Size;
            if (!disposed) { var w = new Writer(4); w.U32(p.Id); relay.Event(slot, EventKind.ForgetPool, w.Array()); }
        }

        void RegionRequest(Obj o, ushort op, ref Reader r)
        {
            if (op == 0) { r.EndWayland(); Delete(o); return; }
            Require(op is 1 or 2);
            var list = ((Region)o.Data!).Rules;
            var rule = new RegionRule(r.I32(), r.I32(), r.I32(), r.I32(), op == 1); r.EndWayland();
            if (rule.Width <= 0 || rule.Height <= 0) return;
            Require(list.Count < 128, Status.Limit); list.Add(rule);
        }
        void SurfaceRequest(Obj o, ushort op, ref Reader r)
        {
            var s = (Surface)o.Data!;
            switch (op)
            {
                case 0: r.EndWayland(); Require(s.Xdg == null && s.Sub == null); DestroySurface(s); Delete(o); Render(); break;
                case 1:
                    uint id = r.U32(); int x = r.I32(), y = r.I32(); r.EndWayland();
                    // x/y were deprecated after v4. For v1–4 keep the pending buffer delta.
                    Require(x is >= -Dimension and <= Dimension && y is >= -Dimension and <= Dimension, Status.BadBuffer);
                    var b = id == 0 ? null : State<Buffer>(id, Kind.Buffer);
                    if (b != null) b.Refs++;
                    if (s.Pending.Buffer != null) Unref(s.Pending.Buffer);
                    s.Pending.Attach = true; s.Pending.Buffer = b;
                    // Nonzero attach offsets are not needed by the normal toplevel path; do not
                    // silently interpret them as a file offset into the backing pool.
                    Require(x == 0 && y == 0, Status.Unsupported);
                    break;
                case 2: case 9:
                    Require(op == 2 || o.Version >= 4);
                    r.I32(); r.I32(); r.I32(); r.I32(); r.EndWayland();
                    // The software path copies an entire new attach. Damage alone does
                    // not reacquire app storage already released by the previous commit.
                    break;
                case 3:
                    uint callback = r.U32(); r.EndWayland(); Require(s.Pending.Frames.Count < 128, Status.Limit);
                    s.Pending.Frames.Add(New(callback, 1, Kind.Callback)); break;
                case 4: uint opaque = r.U32(); r.EndWayland(); if (opaque != 0) Ref(opaque, Kind.Region); break;
                case 5:
                    uint input = r.U32(); r.EndWayland(); s.Pending.SetInput = true;
                    s.Pending.Input = input == 0 ? null : State<Region>(input, Kind.Region).Rules.ToArray(); break;
                case 6: r.EndWayland(); Commit(s); break;
                case 7:
                    Require(o.Version >= 2); int transform = r.I32(); r.EndWayland();
                    Require(transform is >= 0 and <= 7); Require(transform == 0, Status.Unsupported); break;
                case 8:
                    Require(o.Version >= 3); int scale = r.I32(); r.EndWayland();
                    Require(scale is >= 1 and <= 8); s.Pending.Scale = scale; break;
                default: throw new ClientError(Status.BadState);
            }
        }
        void Discard(Update? u)
        {
            if (u == null) return;
            if (u.Buffer != null) { Unref(u.Buffer); u.Buffer = null; }
            foreach (var cb in u.Frames) if (Exists(cb)) Delete(cb);
            u.Frames.Clear();
        }
        void DestroySurface(Surface s)
        {
            if (s.Dead) return;
            s.Dead = true; EnterOutput(s, false);
            if (s.Xdg is { } x) Unmap(x);
            DetachSub(s);
            foreach (var sub in s.Children.ToArray()) DetachSub(sub.Surface);
            Discard(s.Pending); Discard(s.Cache); s.Cache = null;
            if (s.Current != null) { Unref(s.Current); s.Current = null; }
            s.Pixels?.Release(); s.Pixels = null;
        }
        void DetachSub(Surface s)
        {
            if (s.Sub is not { } sub) return;
            sub.Parent.Children.Remove(sub); s.Sub = null;
        }
        void Subcomp(Obj o, ushort op, ref Reader r)
        {
            if (op == 0) { r.EndWayland(); Delete(o); return; }
            Op(op, 1); uint id = r.U32(); var s = State<Surface>(r.U32(), Kind.Surface);
            var p = State<Surface>(r.U32(), Kind.Surface); r.EndWayland();
            Require(s.Sub == null && s.Xdg == null && !s.Cursor && s.Current == null);
            int depth = 0;
            for (Surface? at = p; at != null; at = at.Sub?.Parent)
            { Require(!ReferenceEquals(s, at) && ++depth <= 32); }
            var sub = new Sub(s, p); New(id, 1, Kind.Subsurface, sub); s.Sub = sub; p.Children.Add(sub);
        }
        void SubRequest(Obj o, ushort op, ref Reader r)
        {
            var sub = (Sub)o.Data!; var s = sub.Surface;
            if (op == 0) { r.EndWayland(); if (ReferenceEquals(s.Sub, sub)) DetachSub(s); Delete(o); Render(); return; }
            Require(ReferenceEquals(s.Sub, sub) && !s.Dead && !sub.Parent.Dead);
            switch (op)
            {
                case 1: sub.X = r.I32(); sub.Y = r.I32(); break;
                case 2: case 3:
                    var sibling = State<Surface>(r.U32(), Kind.Surface); r.EndWayland();
                    var list = sub.Parent.Children;
                    Require(!ReferenceEquals(sibling, s) && (ReferenceEquals(sibling, sub.Parent) ||
                        (sibling.Sub != null && ReferenceEquals(sibling.Sub.Parent, sub.Parent))));
                    list.Remove(sub);
                    if (ReferenceEquals(sibling, sub.Parent))
                    {
                        sub.Below = op == 3;
                        int split = list.FindIndex(x => !x.Below); list.Insert(split < 0 ? list.Count : split, sub);
                    }
                    else { sub.Below = sibling.Sub!.Below; list.Insert(list.IndexOf(sibling.Sub) + (op == 2 ? 1 : 0), sub); }
                    break;
                case 4: r.EndWayland(); sub.Sync = true; break;
                case 5:
                    r.EndWayland(); sub.Sync = false;
                    if (!Synchronized(s) && s.Cache is { } cached) { s.Cache = null; QueueBatch(s, cached); }
                    break;
                default: throw new ClientError(Status.BadState);
            }
        }
        static bool Synchronized(Surface s)
        {
            for (var sub = s.Sub; sub != null; sub = sub.Parent.Sub) if (sub.Sync) return true;
            return false;
        }
        void Merge(Update dst, Update src)
        {
            if (src.Attach) { if (dst.Buffer != null) Unref(dst.Buffer); dst.Attach = true; dst.Buffer = src.Buffer; src.Buffer = null; }
            dst.Scale = src.Scale ?? dst.Scale; dst.Geometry = src.Geometry ?? dst.Geometry;
            if (src.SetInput) { dst.SetInput = true; dst.Input = src.Input; }
            Require(src.Frames.Count <= 128 - dst.Frames.Count, Status.Limit); dst.Frames.AddRange(src.Frames);
        }
        void Commit(Surface s)
        {
            var u = s.Pending;
            if (s.Xdg is { } x)
            {
                Require(x.Role != null);
                if (!x.Configured)
                {
                    Require(u.Buffer == null);
                    x.Configured = true; Configure(x);
                }
                if (u.Buffer != null) Require(x.Acked);
            }
            if (Synchronized(s))
            {
                if (s.Cache == null) s.Cache = u;
                else Merge(s.Cache, u);
                s.Pending = new(); return;
            }
            Require(commits.Count < 64, Status.Limit);
            s.Pending = new(); QueueBatch(s, u);
        }
        void QueueBatch(Surface s, Update update)
        {
            if (commits.Count >= 64) { Discard(update); throw new ClientError(Status.Limit); }
            var batch = new Batch(); commits.Enqueue(batch);
            AddEdits(batch, s, update, false, 0);
        }
        void AddEdits(Batch batch, Surface s, Update u, bool forced, int depth)
        {
            int charge = 1 + s.Children.Count;
            if (depth > 32 || charge > Objects - queuedSceneNodes) { Discard(u); throw new ClientError(Status.Limit); }
            var placement = s.Children.Select(x => new Placement(x, x.X, x.Y, x.Below)).ToArray();
            var e = new Edit(s, u, placement); batch.Edits.Add(e);
            queuedSceneNodes += charge; batch.Nodes += charge;
            if (u.Buffer is { } b) { e.Reading = b; b.Uses++; }
            foreach (var p in placement)
            {
                var sub = p.Sub;
                if (!(forced || sub.Sync)) continue;
                var cached = sub.Surface.Cache; sub.Surface.Cache = null;
                AddEdits(batch, sub.Surface, cached ?? new Update(), true, depth + 1);
            }
        }
        void Start(Batch batch)
        {
            batch.Started = true;
            foreach (var e in batch.Edits)
            {
                var s = e.Surface;
                if (s.Dead) continue;
                var b = e.Reading;
                if (b == null) continue;
                int bytes = BufferSpan(b.Pool.Size, b.Offset, b.Width, b.Height, b.Stride, b.Format);
                var debit = relay.Staging.TryReserve(bytes) ?? throw new ClientError(Status.Limit);
                try { e.Pixels = new CpuPixels(debit, b.Width, b.Height, b.Stride, bytes, b.Format == 1, relay.Section?.Rent(bytes)); }
                catch { debit.Dispose(); throw; }
            }
        }
        void PumpCommits()
        {
            long now = relay.Now;
            foreach (var read in reads.Values)
            {
                long sent = Volatile.Read(ref read.Delivery.SentAt);
                Require(sent < 0 || now - sent < Wire.Timeout, Status.BadBuffer);
            }
            if (!commits.TryPeek(out var batch)) return;
            if (!batch.Started) Start(batch);
            bool complete = true;
            foreach (var e in batch.Edits)
            {
                if (e.Pixels == null) continue;
                var b = e.Reading!;
                while (e.Next < b.Bytes && reads.Count < Reads && host.readCount < SessionReads)
                {
                    Require(readTop < uint.MaxValue, Status.Limit);
                    int n = Math.Min(PixelChunk, b.Bytes - e.Next);
                    ulong offset = (ulong)b.Offset + (uint)e.Next;
                    var delivery = new Delivery(); uint id = ++readTop;
                    if (e.Pixels.Range is { } range)
                        delivery.Section = new(relay.Stream, relay.Epoch, slot, id, e.Pixels, range.Offset(e.Next, n), n);
                    reads.Add(id, new(e, e.Next, n, delivery)); e.Next += n; e.InFlight++; host.readCount++;
                    var w = new Writer(20); w.U32(id); w.U32(b.Pool.Id); w.U64(offset); w.U32((uint)n);
                    relay.Event(slot, EventKind.ReadPixels, w.Array(), delivery);
                }
                complete &= e.Next == b.Bytes && e.InFlight == 0;
            }
            if (!complete) return;
            // A synchronized tree becomes visible together, after all of its software reads.
            foreach (var e in batch.Edits) ApplyEdit(e);
            Render();
            commits.Dequeue(); queuedSceneNodes -= batch.Nodes;
            foreach (var e in batch.Edits) Finish(e, true);
        }
        void Pixels(uint id, Status status, ReadOnlySpan<byte> bytes, SectionRead? section)
        {
            if (!reads.Remove(id, out var read)) throw new ClientError(Status.BadBuffer);
            host.readCount--; read.Edit.InFlight--;
            long sent = Volatile.Read(ref read.Delivery.SentAt);
            Require(status == Status.Ok && sent >= 0 && relay.Now - sent < Wire.Timeout &&
                ReferenceEquals(section, read.Delivery.Section) && (section?.Length ?? bytes.Length) == read.Length, Status.BadBuffer);
            if (section == null) bytes.CopyTo(read.Edit.Pixels!.Data.AsSpan(read.At, read.Length));
        }
        void ApplyEdit(Edit e)
        {
            var s = e.Surface; var u = e.Update;
            if (s.Dead) return;
            s.Stacking = e.Children;
            if (u.Scale != null) s.Scale = u.Scale.Value;
            if (u.SetInput) s.Input = u.Input;
            if (u.Geometry != null && s.Xdg is { } x) x.Geometry = u.Geometry;
            if (u.Attach)
            {
                if (s.Current != null) Unref(s.Current);
                s.Current = u.Buffer; u.Buffer = null;
            }
            if (e.Pixels is { Opaque: true, Data: { } data } p)
                for (int y = 0; y < p.Height; y++)
                    for (int x0 = 3; x0 < p.Width * 4; x0 += 4) data[y * p.Stride + x0] = 255;
            if (u.Attach || e.Pixels != null) { s.Pixels?.Release(); s.Pixels = e.Pixels; e.Pixels = null; }
        }
        void Finish(Edit e, bool done)
        {
            e.Pixels?.Release();
            if (e.Reading is { } b)
            {
                if (--b.Uses == 0 && done && Exists(b.Object)) Send(b.Object, 0);
            }
            if (done && !e.Surface.Dead)
                foreach (var callback in e.Update.Frames) if (Exists(callback)) Send(callback, 0, w => w.U32(host.Time));
            Discard(e.Update);
        }
        void ClearCommits()
        {
            host.readCount -= reads.Count; reads.Clear();
            while (commits.TryDequeue(out var batch)) foreach (var edit in batch.Edits) Finish(edit, false);
            queuedSceneNodes = 0;
        }

        void Shell(Obj o, ushort op, ref Reader r)
        {
            switch (op)
            {
                case 0: r.EndWayland(); Require(!Of(Kind.XdgSurface).Any(x => ReferenceEquals(((Xdg)x.Data!).Shell, o))); Delete(o); break;
                case 1: uint id = r.U32(); r.EndWayland(); New(id, o.Version, Kind.Positioner, new Positioner()); break;
                case 2:
                    uint shellId = r.U32(); var s = State<Surface>(r.U32(), Kind.Surface); r.EndWayland();
                    Require(s.Xdg == null && s.Sub == null && !s.Cursor && s.Current == null && s.Pending.Buffer == null);
                    var x = new Xdg(s, o); x.Object = New(shellId, o.Version, Kind.XdgSurface, x); s.Xdg = x; break;
                case 3: r.U32(); break; // No pings are generated on the synchronous transport.
                default: throw new ClientError(Status.BadState);
            }
        }
        void PositionerRequest(Obj o, ushort op, ref Reader r)
        {
            var p = (Positioner)o.Data!;
            switch (op)
            {
                case 0: r.EndWayland(); Delete(o); break;
                case 1: p.Width = r.I32(); p.Height = r.I32(); Require(p.Width is > 0 and <= Dimension && p.Height is > 0 and <= Dimension); break;
                case 2: p.Ax = r.I32(); p.Ay = r.I32(); p.Aw = r.I32(); p.Ah = r.I32(); Require(p.Aw > 0 && p.Ah > 0); break;
                case 3: p.Anchor = r.U32(); Require(p.Anchor <= 8); break;
                case 4: p.Gravity = r.U32(); Require(p.Gravity <= 8); break;
                case 5: Require((r.U32() & ~63U) == 0); break; // no output constraints requested by this compositor
                case 6: p.Ox = r.I32(); p.Oy = r.I32(); break;
                case 7: Require(o.Version >= 3); break;
                case 8: Require(o.Version >= 3 && r.I32() > 0 && r.I32() > 0); break;
                case 9: Require(o.Version >= 3); r.U32(); break;
                default: throw new ClientError(Status.BadState);
            }
        }
        void XdgRequest(Obj o, ushort op, ref Reader r)
        {
            var x = (Xdg)o.Data!;
            switch (op)
            {
                case 0: r.EndWayland(); Require(x.Role == null); x.Surface.Xdg = null; Delete(o); break;
                case 1: uint id = r.U32(); r.EndWayland(); Require(x.Role == null); x.Role = New(id, o.Version, Kind.Toplevel, x); break;
                case 2:
                    uint popup = r.U32(); uint parent = r.U32(); var pos = State<Positioner>(r.U32(), Kind.Positioner); r.EndWayland();
                    Require(x.Role == null && parent != 0);
                    var p = State<Xdg>(parent, Kind.XdgSurface); Require(p.Role != null);
                    for (Xdg? at = p; at != null; at = at.Parent) Require(!ReferenceEquals(at, x));
                    x.Parent = p; x.Position = pos.Position(); x.Role = New(popup, o.Version, Kind.Popup, x); break;
                case 3:
                    var g = new RegionRule(r.I32(), r.I32(), r.I32(), r.I32(), true); r.EndWayland();
                    Require(x.Role != null && g.Width is > 0 and <= Dimension && g.Height is > 0 and <= Dimension); x.Surface.Pending.Geometry = g; break;
                case 4:
                    uint token = r.U32(); r.EndWayland(); int index = x.Offers.IndexOf(token);
                    Require(index >= 0); x.Offers.RemoveRange(0, index + 1); x.Acked = true; break;
                default: throw new ClientError(Status.BadState);
            }
        }
        void Configure(Xdg x)
        {
            if (!x.Configured || x.Role == null) return;
            Require(x.Offers.Count < 256, Status.Limit);
            if (x.Role.Kind == Kind.Toplevel)
                Send(x.Role, 0, w =>
                {
                    w.I32(x.TargetWidth); w.I32(x.TargetHeight);
                    w.U32((uint)((x.Maximized ? 4 : 0) + (x.Fullscreen ? 4 : 0) + (x.Activated ? 4 : 0)));
                    if (x.Maximized) w.U32(1); if (x.Fullscreen) w.U32(2); if (x.Activated) w.U32(4);
                });
            else Send(x.Role, 0, w => { w.I32(x.Position.X); w.I32(x.Position.Y); w.I32(x.Position.W); w.I32(x.Position.H); });
            uint token = host.Serial(); x.Offers.Add(token); Send(x.Object, 0, w => w.U32(token));
        }
        void Unmap(Xdg x)
        {
            if (x.Window is { } w) { x.Window = null; w.Withdraw(); }
        }
        void DestroyRole(Obj o, Xdg x)
        {
            Unmap(x); x.Role = null; x.Parent = null; x.Configured = x.Acked = false; x.Offers.Clear();
            if (x.Surface.Current != null) { Unref(x.Surface.Current); x.Surface.Current = null; }
            x.Surface.Pixels?.Release(); x.Surface.Pixels = null;
            Delete(o); EnterOutput(x.Surface, false); Render();
        }
        void ToplevelRequest(Obj o, ushort op, ref Reader r)
        {
            var x = (Xdg)o.Data!;
            switch (op)
            {
                case 0: r.EndWayland(); DestroyRole(o, x); break;
                case 1: uint parent = r.U32(); if (parent != 0) Require(!ReferenceEquals(State<Xdg>(parent, Kind.Toplevel), x)); break;
                case 2: x.Title = r.String(); r.EndWayland(); x.Window?.Metadata(x.Title, x.AppId); break;
                case 3: x.AppId = r.String(); r.EndWayland(); x.Window?.Metadata(x.Title, x.AppId); break;
                case 4: Ref(r.U32(), Kind.Seat); r.U32(); r.I32(); r.I32(); break; // advisory host window menu
                case 5: Ref(r.U32(), Kind.Seat); r.U32(); break; // no privileged desktop move/grab
                case 6: Ref(r.U32(), Kind.Seat); r.U32(); Require(r.U32() is 0 or 1 or 2 or 4 or 5 or 6 or 8 or 9 or 10); break;
                case 7: case 8: Require(r.I32() >= 0 && r.I32() >= 0); break;
                case 9: case 10: r.EndWayland(); x.Maximized = op == 9; Configure(x); break;
                case 11: uint output = r.U32(); if (output != 0) Ref(output, Kind.Output); r.EndWayland(); x.Fullscreen = true; Configure(x); break;
                case 12: r.EndWayland(); x.Fullscreen = false; Configure(x); break;
                case 13: break; // presentation policy: do not minimize the Windows owner from guest input
                default: throw new ClientError(Status.BadState);
            }
        }
        void PopupRequest(Obj o, ushort op, ref Reader r)
        {
            var x = (Xdg)o.Data!;
            switch (op)
            {
                case 0: r.EndWayland(); DestroyRole(o, x); break;
                case 1: Ref(r.U32(), Kind.Seat); r.U32(); Require(!x.Configured); break;
                case 2:
                    Require(o.Version >= 3); var position = State<Positioner>(r.U32(), Kind.Positioner).Position(); uint token = r.U32(); r.EndWayland();
                    x.Position = position; Send(o, 2, w => w.U32(token)); Configure(x); Render(); break;
                default: throw new ClientError(Status.BadState);
            }
        }

        static (int X, int Y) Pos(int x, int y, long dx, long dy) => ((int)Math.Clamp(x + dx, -1048576, 1048576), (int)Math.Clamp(y + dy, -1048576, 1048576));
        IEnumerable<(Surface Surface, int X, int Y)> Tree(Surface s, int x, int y, Xdg[] popups, int depth = 0)
        {
            if (depth > 32 || s.Dead || s.Pixels == null) yield break;
            foreach (var p in s.Stacking.Where(p => p.Below && ReferenceEquals(p.Sub.Surface.Sub, p.Sub)))
            {
                var pt = Pos(x, y, p.X, p.Y);
                foreach (var t in Tree(p.Sub.Surface, pt.X, pt.Y, popups, depth + 1)) yield return t;
            }
            yield return (s, x, y);
            foreach (var p in s.Stacking.Where(p => !p.Below && ReferenceEquals(p.Sub.Surface.Sub, p.Sub)))
            {
                var pt = Pos(x, y, p.X, p.Y);
                foreach (var t in Tree(p.Sub.Surface, pt.X, pt.Y, popups, depth + 1)) yield return t;
            }
            if (s.Xdg is { } shell)
                foreach (var popup in popups.Where(p => ReferenceEquals(p.Parent, shell)))
                {
                    // Popup coordinates are relative to parent window geometry, not the
                    // parent's complete shadow/buffer extent.
                    var pt = Pos(x, y, (long)popup.Position.X + (shell.Geometry?.X ?? 0) - (popup.Geometry?.X ?? 0),
                        (long)popup.Position.Y + (shell.Geometry?.Y ?? 0) - (popup.Geometry?.Y ?? 0));
                    foreach (var t in Tree(popup.Surface, pt.X, pt.Y, popups, depth + 1)) yield return t;
                }
        }
        internal Xdg[] Popups() => Of(Kind.Popup).Select(o => (Xdg)o.Data!).ToArray();
        internal IEnumerable<(Surface Surface, int X, int Y)> Tree(Xdg x, Xdg[] popups) =>
            Tree(x.Surface, Pos(0, 0, -(long)(x.Geometry?.X ?? 0), 0).X, Pos(0, 0, 0, -(long)(x.Geometry?.Y ?? 0)).Y, popups);
        void Render()
        {
            if (disposed || !slot.Alive) return;
            var mapped = new HashSet<Surface>(); var popups = Popups();
            foreach (var o in Of(Kind.Toplevel))
            {
                var x = (Xdg)o.Data!; var s = x.Surface;
                if (s.Pixels == null || !x.Acked) { Unmap(x); continue; }
                if (x.Window == null)
                {
                    x.Window = new WaylandWindow(relay, slot, s.Object.Id, ++host.windowLife);
                    x.Window.Metadata(x.Title, x.AppId); relay.Display.Add(x.Window);
                }
                var layers = Tree(x, popups).Select(t =>
                {
                    mapped.Add(t.Surface); return new SceneLayer(t.Surface.Pixels!, t.X, t.Y, t.Surface.Scale);
                }).ToArray();
                x.Window.Publish(layers, x.Geometry?.Width ?? Math.Max(1, s.Pixels.Width / s.Scale),
                    x.Geometry?.Height ?? Math.Max(1, s.Pixels.Height / s.Scale));
            }
            foreach (var o in Of(Kind.Surface)) { var s = (Surface)o.Data!; EnterOutput(s, mapped.Contains(s)); }
        }
    }
}
