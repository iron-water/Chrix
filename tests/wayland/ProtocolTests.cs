// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Wayland;

static class ProtocolTests
{
    static void Check(bool ok, string reason) { if (!ok) throw new InvalidOperationException(reason); }
    static int Main()
    {
        try { Run().GetAwaiter().GetResult(); FeatureTests.Run().GetAwaiter().GetResult(); return 0; }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
    internal static async Task Run(Func<WaylandEndpoint, WaylandDisplay, WaylandWindow, Guest, Task>? testPresentation = null)
    {
        string instance = new('1', 32), run = new('2', 32);
        Guid auth = Guid.NewGuid();
        using var endpoint = new WaylandEndpoint(instance, run, auth);
        var resource = new WaylandResourcePort(endpoint, auth);
        static bool Query(WaylandResourcePort port, ulong token, WaylandResourceCommand cmd) => port.Dispatch(token, (uint)cmd, [])[0] == 1;
        Check(!Query(resource, 1, WaylandResourceCommand.Open) && endpoint.GetState() == default, "no default display authorization");
        using var display = endpoint.Attach(allowTextClipboard: true);
        Check(!Query(new WaylandResourcePort(endpoint, Guid.NewGuid()), 2, WaylandResourceCommand.Open), "other worker resource cannot attach");
        var guest = new Guest(resource, stream: 2);
        guest.Open(7, expectedFeatures: 3);
        Check(endpoint.GetState() is { Attached: true, Connected: true, Parked: false, FeatureBits: 3 }, "status reflects negotiated relay only");
        var contender = new Guest(resource, stream: 3);
        contender.Open(1, expectedFeatures: 0, Status.Busy);
        Check(!Query(resource, 3, WaylandResourceCommand.IsOpen), "busy hello retires the second transport");
        guest.Request(RequestKind.OpenClient, 1);
        guest.Native(1, 1, 1, w => w.U32(2)); // get_registry
        guest.Bind(1, "wl_compositor", 4, 3);
        guest.Bind(3, "wl_shm", 1, 4);
        guest.Bind(6, "xdg_wm_base", 3, 5);
        guest.Bind(5, "wl_seat", 7, 6);
        guest.Bind(7, "wl_data_device_manager", 3, 7);
        guest.Native(6, 1, 1, w => w.U32(8)); // keyboard
        guest.Native(7, 1, 1, w => { w.U32(9); w.U32(6); }); // data device for seat 6
        guest.Native(3, 0, 1, w => w.U32(10)); // surface
        guest.Native(5, 2, 1, w => { w.U32(11); w.U32(10); });
        guest.Native(11, 1, 1, w => w.U32(12)); // toplevel
        guest.Native(12, 2, 1, w => w.String("fixture window"));
        guest.Native(10, 6, 1); // initial bufferless commit
        var config = await guest.Until(e => e.Native(1, 11, 0));
        guest.Native(11, 4, 1, w => w.U32(config.U32(16))); // ack_configure
        guest.Native(4, 0, 1, w => { w.U32(20); w.U32(4096); }, FdKind.ShmPool, 1);
        guest.Native(20, 0, 1, w => { w.U32(21); w.U32(4); w.U32(2); w.U32(2); w.U32(12); w.U32(1); });
        guest.Native(20, 1, 1); // does not free the application's pool while buffer live
        guest.Native(10, 1, 1, w => { w.U32(21); w.U32(0); w.U32(0); });
        guest.Native(10, 3, 1, w => w.U32(22)); // callback
        guest.Native(10, 6, 1);
        var pixels = await guest.Until(e => e.Client == 1 && e.Kind == EventKind.ReadPixels);
        Check(pixels.U32(4) == 1 && pixels.U64(8) == 4 && pixels.U32(16) == 24, "checked offset and stride, no RAM reference");
        Check(display.Windows.Count == 0 && !guest.Seen.Any(e => e.Native(1, 21, 0)), "no present or release before copy");
        guest.Request(RequestKind.PixelData, 1, w =>
        {
            w.U32(pixels.U32(0)); w.U16(0); w.U16(0); w.U32(24);
            w.Bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 12, 13, 14, 15, 16, 17, 18, 19, 9, 9, 9, 9]);
        });
        await guest.Until(e => e.Native(1, 21, 0));
        await guest.Until(e => e.Native(1, 22, 0));
        var window = display.Windows.Single();
        using (var scene = window.AcquireScene() ?? throw new InvalidOperationException("missing committed scene"))
        {
            byte[] row = new byte[8];
            scene.Layers[0].ReadRow(1, row);
            Check(scene.Width == 2 && scene.Height == 2 && row.SequenceEqual(new byte[] { 12, 13, 14, 255, 16, 17, 18, 255 }), "copy honors stride and XRGB opacity");
        }
        guest.Native(10, 9, 1, w => { w.I32(0); w.I32(0); w.I32(2); w.I32(2); });
        guest.Native(10, 3, 1, w => w.U32(24));
        guest.Native(10, 6, 1);
        await guest.Until(e => e.Native(1, 24, 0));
        Check(!guest.Seen.Any(e => e.Kind == EventKind.ReadPixels), "damage-only commit never reads an already released app buffer");
        Check(window.Focus(true), "explicit current window focus");
        var enter = await guest.Until(e => e.Native(1, 8, 1));
        var map = await guest.Until(e => e.Native(1, 8, 0));
        Check(map.U16(4) == 1 && map.U16(24) == (ushort)FdKind.Keymap && map.Payload[^1] == 0, "sealed-map sideband descriptor shape");
        Check(window.Key(30, true), "physical evdev key queued");
        var key = await guest.Until(e => e.Native(1, 8, 3));
        Check(key.U32(24) == 30 && key.U32(28) == 1, "keyboard event contains raw evdev and pressed state");

        guest.Native(7, 0, 1, w => w.U32(30));
        guest.Native(30, 0, 1, w => w.String("text/plain;charset=utf-8"));
        guest.Native(9, 1, 1, w => { w.U32(30); w.U32(enter.U32(16)); });
        var read = window.CopyTextAsync();
        var source = await guest.Until(e => e.Native(1, 30, 1));
        int fdAt = 8 + (int)source.U32(0);
        Check(source.U16(fdAt) == (ushort)FdKind.ClipboardSource, "guest selection copied only on explicit gesture");
        uint sourceId = source.U32(fdAt + 4);
        byte[] utf8 = "中文🙂"u8.ToArray();
        guest.Clip(sourceId, 0, 0, utf8[..2]);
        Check(!read.IsCompleted, "no partial clipboard publication");
        guest.Clip(sourceId, 2, 0, utf8[2..]);
        guest.Clip(sourceId, (uint)utf8.Length, 1, []);
        Check(await read.WaitAsync(TimeSpan.FromSeconds(2)) == "中文🙂", "UTF-8 clipboard reassembled before publication");

        Check(!window.PasteText(new string('界', 1366)), "UTF-8 above the atomic guest pipe limit cannot begin a paste");
        Check(window.PasteText("文本"), "explicit host paste queued");
        var offer = await guest.Until(e => e.Native(1, 9, 0));
        guest.Native(offer.U32(16), 1, 1, w => w.String("text/plain;charset=utf-8"), FdKind.ClipboardSink, 1);
        var clip = await guest.Until(e => e.Kind == EventKind.ClipboardData && e.U16(8) == 0);
        var end = await guest.Until(e => e.Kind == EventKind.ClipboardData && e.U16(8) == 1);
        Check(clip.Payload.AsSpan(16).SequenceEqual("文本"u8) && end.U32(4) == clip.U32(12), "guest clipboard sink completes exactly");
        guest.Native(7, 0, 1, w => w.U32(31));
        guest.Native(9, 0, 1, w => { w.U32(31); w.U32(10); w.U32(0); w.U32(enter.U32(16)); });
        await guest.Until(e => e.Native(1, 31, 2)); // no DnD target; cancel source

        endpoint.SetParked(true);
        Check(!window.IsFocused && !window.Key(31, true) && Query(resource, 2, WaylandResourceCommand.IsOpen), "checkpoint suspension clears focus, not parent transport");
        endpoint.SetParked(false);
        await guest.Until(e => e.Native(1, 8, 2));
        Check(!window.IsFocused, "resume does not restore focus or replay input");
        guest.Request(RequestKind.OpenClient, 2);
        guest.Native(77, 0, 2);
        var rejected = await guest.Until(e => e.Client == 2 && e.Kind == EventKind.ClientClosed);
        Check(rejected.U16(0) == (ushort)Status.BadState && window.IsAlive, "bad client isolated from current window");
        guest.Request(RequestKind.CloseClient, 2, status: Status.NoClient);
        guest.Request(RequestKind.OpenClient, 2, status: Status.BadState);

        if (testPresentation is not null) await testPresentation(endpoint, display, window, guest);
        endpoint.Revoke();
        Check(!window.IsAlive && !window.Focus(true) && window.AcquireScene() == null &&
            !Query(resource, 2, WaylandResourceCommand.IsOpen) && endpoint.GetState() == default,
            "revoke retires leases, input, status and stream without guest polling");
        using var successor = endpoint.Attach();
        var fresh = new Guest(resource, stream: 4);
        fresh.Open(3, expectedFeatures: 1);
        Check(fresh.Epoch > guest.Epoch && successor.Windows.Count == 0, "fresh epoch with no old visuals or clipboard");
        var stale = fresh.Exchange(RequestKind.Poll, 0, epochOverride: guest.Epoch);
        Check(stale.SequenceEqual(new[] { (byte)WaylandFlowAction.Reset }) && !Query(resource, 4, WaylandResourceCommand.IsOpen), "stale epoch resets only this flow");
        using var restored = new WaylandEndpoint(instance, new string('3', 32), Guid.NewGuid());
        Check(!restored.Open(auth, 2), "restored worker does not inherit old resource authority");
        Console.WriteLine("PASS P6 host: policy and resource identity, copy/commit/release, input, UTF-8 clipboard, DnD cancellation, parking, revoke and epoch isolation");
    }

    internal sealed record Event(EventKind Kind, uint Client, byte[] Payload)
    {
        internal ushort U16(int at) => System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(Payload.AsSpan(at));
        internal uint U32(int at) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(Payload.AsSpan(at));
        internal ulong U64(int at) => System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(Payload.AsSpan(at));
        internal bool Native(uint id, uint obj, ushort opcode) => Kind == EventKind.Wayland && Client == id && U32(8) == obj && U16(12) == opcode;
    }
    internal delegate byte[] DispatchCommand(ulong stream, uint command, ReadOnlySpan<byte> body);
    internal sealed class Guest(DispatchCommand dispatch, ulong stream)
    {
        internal Guest(WaylandResourcePort port, ulong stream) : this(port.Dispatch, stream) { }
        uint seq;
        internal ulong Epoch { get; private set; }
        internal List<Event> Seen { get; } = [];
        byte[] Dispatch(WaylandResourceCommand cmd, ReadOnlySpan<byte> body) => dispatch(stream, (uint)cmd, body);
        internal byte[] Exchange(RequestKind kind, uint client, Action<Writer>? body = null, ulong? epochOverride = null)
        {
            var w = new Writer();
            w.U32(Wire.Magic); w.U16(Wire.Major); w.U16((ushort)kind); w.U32(++seq); w.U32(client); w.U64(epochOverride ?? Epoch);
            body?.Invoke(w);
            return Dispatch(WaylandResourceCommand.Frame, w.Span);
        }
        internal void Open(uint features, uint expectedFeatures, Status status = Status.Ok)
        {
            Check(Dispatch(WaylandResourceCommand.Open, []).SequenceEqual(new byte[] { 1 }), "eligible private flow opens");
            var bytes = Exchange(RequestKind.Hello, 0, w => w.U32(features));
            Check(bytes[0] == (byte)(status == Status.Ok ? WaylandFlowAction.Keep : WaylandFlowAction.ReplyThenReset), "expected handshake transport action");
            var reader = new Reader(bytes.AsSpan(1));
            Check(reader.U32() == Wire.Magic && reader.U16() == Wire.Major && reader.U16() == Wire.Reply && reader.U32() == 1 && reader.U32() == 0, "hello echo");
            Epoch = reader.U64();
            Check((status == Status.Ok ? Epoch != 0 : Epoch == 0) && reader.U16() == (ushort)status && reader.U16() == 0 && reader.U32() == expectedFeatures, "negotiated capability intersection");
            reader.End();
        }
        internal void Request(RequestKind kind, uint client, Action<Writer>? body = null, Status status = Status.Ok)
        {
            var bytes = Exchange(kind, client, body);
            Check(bytes[0] == (byte)WaylandFlowAction.Keep, "expected valid reply");
            var r = new Reader(bytes.AsSpan(1));
            Check(r.U32() == Wire.Magic && r.U16() == Wire.Major && r.U16() == Wire.Reply && r.U32() == seq && r.U32() == client && r.U64() == Epoch, "reply scope");
            Check(r.U16() == (ushort)status, $"request {kind}: unexpected status");
            ushort n = r.U16(); Check(r.U32() == 0 && (kind == RequestKind.Poll || n == 0), "reply shape");
            for (int i = 0; i < n; i++)
            {
                var type = (EventKind)r.U16(); Check(r.U16() == 0, "reserved"); uint target = r.U32();
                Seen.Add(new(type, target, r.Take((int)r.U32()).ToArray()));
            }
            r.End();
        }
        internal void Native(uint obj, ushort opcode, uint client, Action<Writer>? args = null, FdKind fd = FdKind.None, uint reference = 0) =>
            Request(RequestKind.Wayland, client, w =>
            {
                var payload = new Writer(); args?.Invoke(payload);
                int n = payload.Length + 8;
                w.U32((uint)n); w.U16(fd == FdKind.None ? (ushort)0 : (ushort)1); w.U16(0);
                w.U32(obj); w.U32(((uint)n << 16) | opcode); w.Bytes(payload.Span);
                if (fd != FdKind.None) { w.U16((ushort)fd); w.U16(0); w.U32(reference); w.U32(0); }
            });
        internal void Bind(uint global, string iface, uint version, uint obj) =>
            Native(2, 0, 1, w => { w.U32(global); w.String(iface); w.U32(version); w.U32(obj); });
        internal void Clip(uint id, uint offset, ushort flag, byte[] data) => Request(RequestKind.ClipboardData, 1, w =>
        { w.U32(id); w.U32(offset); w.U16(flag); w.U16(0); w.U32((uint)data.Length); w.Bytes(data); });
        internal async Task<Event> Until(Func<Event, bool> predicate)
        {
            long deadline = Environment.TickCount64 + 3000;
            for (;;)
            {
                if (Seen.FindIndex(e => predicate(e)) is >= 0 and var i) { var hit = Seen[i]; Seen.RemoveAt(i); return hit; }
                Check(Environment.TickCount64 < deadline, "missing asynchronous event");
                Request(RequestKind.Poll, 0);
                await Task.Delay(8);
            }
        }
    }
}
