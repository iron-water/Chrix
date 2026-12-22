// SPDX-License-Identifier: GPL-2.0-or-later
extern alias ChrixBroker;
using System.Buffers.Binary;
using System.Text.Json;
using Chrix.Sdk;
using Chrix.Wayland;
using ChrixBroker::Chrix.Devices;
using ChrixBroker::Chrix.Product;

static class BrokerTests
{
    static void Check(bool condition, string context) { if (!condition) throw new InvalidOperationException(context); }

    internal static async Task Run()
    {
        string root = Path.Combine(AppContext.BaseDirectory, "g7-state-" + Guid.NewGuid().ToString("N"));
        string? oldHome = Environment.GetEnvironmentVariable("CHRIX_HOME"), oldAssets = Environment.GetEnvironmentVariable("CHRIX_ASSETS");
        try
        {
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("CHRIX_HOME", root);
            string manifest = Path.Combine(root, "manifest.json");
            Environment.SetEnvironmentVariable("CHRIX_ASSETS", manifest);
            string sha = new('a', 64);
            var assets = new Assets(1, "test.cpio", sha, "root.squashfs", sha, "blank.ext4", sha, Architecture: "amd64");
            foreach (string name in new[] { assets.Initrd, assets.Root, assets.Blank }) File.WriteAllBytes(Path.Combine(root, name), [1]);
            Workspace.Write(manifest, assets);
            Check(!Features.WaylandAvailable("amd64"), "old asset manifests do not advertise Wayland");
            File.Delete(manifest);
            Workspace.Write(manifest, assets with { WaylandRelay = true });
            var machine = Workspace.New("fixture", sha, "restricted", null, false, []) with { Architecture = "amd64" };
            Workspace.Write(Path.Combine(Directory.CreateDirectory(Path.Combine(root, machine.Name)).FullName, "environment.json"), machine);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            string daemonName = "chrix-g7-test-" + machine.Id;
            using var listener = DaemonServer.Listen(daemonName, first: true);
            var capabilities = Features.Detect();
            Check(capabilities.Contains("wayland"), "daemon advertises a relay-backed image");
            var serve = Serve();
            async Task Serve()
            {
                await listener.WaitForConnectionAsync(deadline.Token);
                await RpcConnection.Serve(listener, capabilities, deadline.Token);
            }
            try { await TestRun(machine, daemonName, deadline.Token); }
            finally { await deadline.CancelAsync(); await serve; }
        }
        finally
        {
            Environment.SetEnvironmentVariable("CHRIX_HOME", oldHome);
            Environment.SetEnvironmentVariable("CHRIX_ASSETS", oldAssets);
            Directory.Delete(root, recursive: true);
        }
    }

    static async Task TestRun(Instance record, string daemonName, CancellationToken token)
    {
        await using var daemon = await MachineClient.ConnectAsync(daemonName, token);
        var machine = new Chrix.Ui.ChrixMachineIdentity(record.Name, record.Id);
        Task<JsonElement> StatusAsync() => daemon.CallAsync("wayland.status", new { name = record.Name, expectedId = record.Id }, token);
        Task<JsonElement> ConfigureAsync(bool enabled, bool clipboard) => daemon.CallAsync("wayland.configure",
            new { name = record.Name, expectedId = record.Id, enabled, clipboardText = clipboard }, token);
        Check((await StatusAsync()).GetProperty("state").ValueEquals("disabled"), "daemon routes disabled status");
        var configured = await ConfigureAsync(true, false);
        Check(configured.GetProperty("state").ValueEquals("waiting") && configured.GetProperty("features").GetArrayLength() == 0,
            "stopped preference changes do not create an attached display");
        _ = await ConfigureAsync(false, false);
        using var lifetime = Workspace.AcquireLease(record.Name);
        var host = new LiveResources(record, new([], [], null, false, null, null), null);
        string name = Workspace.Pipe(record);
        using var control = new Control(name, host);
        var prepared = control.PrepareRun();
        control.BeginRun(null, 1, false);
        Check(prepared == control.RunId, "display identity matches the activated slot");
        using var runtime = new WaylandRuntime(record.Id, control.RunId, enabled: false, clipboardText: false);
        control.Wayland = runtime;
        var session = new ResourceSession(null, null, null, runtime.Session, b => b, wayland: runtime.Dispatch);
        byte[] Call(ulong stream, uint command, byte[] body) => session.Dispatch(WaylandResource.Op, stream, command, body);
        var guest = new Guest(new VsockDevice(b => b, wayland: Call));
        var presenter = new WaylandPresentationPresenter();
        Task<Outcome> Request(string operation, string path) => Control.Request(name, new(operation, path), token);

        Check(session.Dispatch(1, 0, 0, [])[WaylandResource.AvailabilityIndex] == 1, "worker has the op25 transport");
        Check((await Request("wayland-present", "attach")).Exit == 13, "default presentation grant is denied");
        guest.Send(VsockDevice.WaylandPort, 100, 1);
        await guest.Expect(VsockDevice.WaylandPort, 100, 3);
        guest.Send(VsockDevice.ControlPort, 101, 1);
        await guest.Expect(VsockDevice.ControlPort, 101, 2);

        _ = await ConfigureAsync(enabled: true, clipboard: true);
        using var attachment = await presenter.AttachAsync(machine, token);
        await Until(() => runtime.Status.Attached);
        Check((await Request("wayland-present", "attach")).Exit == 16, "second host cannot take over an active presenter");
        ulong epoch = await guest.Hello(102, features: 3, expected: Status.Ok, negotiated: 3);
        await Until(() => runtime.Status.Connected);
        var status = await StatusAsync();
        Check(status.GetProperty("state").ValueEquals("connected") && status.GetProperty("features").EnumerateArray()
            .Select(f => f.GetString()).SequenceEqual(new[] { "softwareShm", "clipboardText" }),
            "daemon observes the real negotiated features through the running broker");

        await guest.Hello(103, features: 1, expected: Status.Busy, negotiated: 0);
        await guest.Expect(VsockDevice.WaylandPort, 103, 3); // terminal reply drains before reset
        await runtime.SetParkedAsync(true);
        await Until(() => runtime.Status.Parked);
        Check(runtime.Status.Connected, "checkpoint keeps the parent's relay transport");
        Check((await Request("wayland-present", "attach")).Exit == 16, "park cannot grant new focus");
        await runtime.SetParkedAsync(false);
        await Until(() => !runtime.Status.Parked);
        byte[] poll = await guest.RoundTrip(VsockDevice.WaylandPort, 102, Message(RequestKind.Poll, seq: 2, epoch));
        Check(BinaryPrimitives.ReadUInt64LittleEndian(poll.AsSpan(16)) == epoch &&
            BinaryPrimitives.ReadUInt16LittleEndian(poll.AsSpan(24)) == (ushort)Status.Ok, "resume keeps the original epoch");

        guest.Send(VsockDevice.WaylandPort, 102, 4, flags: 2);
        await guest.Expect(VsockDevice.WaylandPort, 102, 3);
        await Until(() => !runtime.Status.Connected);
        ulong second = await guest.Hello(104, 3, Status.Ok, 3);
        Check(second > epoch, "new stream after half-close gets a fresh epoch");
        guest.Send(VsockDevice.WaylandPort, 104, 4, flags: 1);
        await guest.Expect(VsockDevice.WaylandPort, 104, 3);
        ulong third = await guest.Hello(105, 3, Status.Ok, 3);
        Check(third > second, "receive half-close also retires the stream");

        guest.Send(VsockDevice.WaylandPort, 105, 5, Guest.Frame(Message(RequestKind.Poll, seq: 2, third)));
        var revoked = await ConfigureAsync(enabled: false, clipboard: false);
        Check(revoked.GetProperty("state").ValueEquals("disabled") && revoked.GetProperty("features").GetArrayLength() == 0,
            "daemon clears observed features at revocation");
        await guest.Expect(VsockDevice.WaylandPort, 105, 3);
        await Until(() => !attachment.IsValid);
        byte[] echoed = await guest.RoundTrip(VsockDevice.ControlPort, 101, "control unaffected"u8.ToArray());
        Check(echoed.AsSpan().SequenceEqual("control unaffected"u8), "4040 stays live across graphics revoke");

        _ = await ConfigureAsync(enabled: true, clipboard: false);
        using var next = await presenter.AttachAsync(machine, token);
        await Until(() => runtime.Status.Attached);
        ulong fresh = await guest.Hello(106, 3, Status.Ok, 1);
        Check(fresh > third, "presenter replacement cannot repeat the old lease's epoch");
        guest.Send(VsockDevice.WaylandPort, 106, 5, Guest.Frame(Message(RequestKind.Poll, 2, third)));
        await guest.Expect(VsockDevice.WaylandPort, 106, 3);
        ulong beforeReset = await guest.Hello(107, 1, Status.Ok, 1);
        guest.RebindAfterFork();
        await Until(() => !runtime.Status.Connected);
        Check(await guest.Hello(108, 1, Status.Ok, 1) > beforeReset, "transport-reset reconnects with new flow and epoch");
        next.Dispose();
        await Until(() => !runtime.Status.Attached);

        using var child = new WaylandRuntime(Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N"), enabled: false, clipboardText: false);
        Check(child.Session != runtime.Session && child.Present("attach").Exit == 13, "new worker starts without any parent display authority");
        Console.WriteLine("PASS G7 daemon RPC, real broker pipes and virtio queues: 4044/op25 framing, 4040 coexistence, policy, park, both half-closes, revoke, stale epoch, replacement presenter and transport-reset");
    }

    static async Task Until(Func<bool> check)
    {
        long until = Environment.TickCount64 + 2000;
        while (!check())
        {
            Check(Environment.TickCount64 < until, "presentation state did not converge");
            await Task.Delay(5);
        }
    }

    static byte[] Message(RequestKind kind, uint seq, ulong epoch, uint features = 0)
    {
        var w = new Writer();
        w.U32(Wire.Magic); w.U16(Wire.Major); w.U16((ushort)kind); w.U32(seq); w.U32(0); w.U64(epoch);
        if (kind == RequestKind.Hello) w.U32(features);
        return w.Array();
    }

    internal sealed class Guest
    {
        const int Header = 44, Tx = 8192, Rx = 16384;
        readonly Dma memory = new(new byte[32768]);
        readonly DeviceBus bus;
        readonly VsockDevice device;
        ushort txOrdinal, rxOrdinal;

        internal Guest(VsockDevice device)
        {
            this.device = device;
            bus = new([device]);
            Write(112, 1); Write(112, 3); Write(36, 1); Write(32, 1); Write(112, 11);
            for (uint queue = 0; queue <= 2; queue++)
            {
                uint table = Table(queue);
                Write(48, queue); Write(56, 4); Write(128, table); Write(144, table + 128); Write(160, table + 256); Write(68, 1);
            }
            Write(112, 15);
        }

        static uint Table(uint queue) => 1024 + 1024 * queue;
        void Write(uint register, uint value) => bus.Access(memory, 0, register, 4, true, value);
        void Tick() => bus.Access(memory, uint.MaxValue, 0, 0, false, 0);

        void Post(uint queue, uint address, uint length, bool writable, ushort ordinal)
        {
            uint table = Table(queue), avail = table + 128;
            memory.W32(table, address); memory.W32(table + 4, 0); memory.W32(table + 8, length);
            memory.W16(table + 12, writable ? (ushort)2 : (ushort)0);
            memory.W16(avail + 4 + 2u * (uint)(ordinal % 4), 0);
            memory.W16(avail + 2, (ushort)(ordinal + 1));
            Write(80, queue);
        }

        internal void RebindAfterFork()
        {
            device.RebindAfterFork();
            memory.W32(Rx, uint.MaxValue);
            Post(2, Rx, 4, writable: true, 0);
            Check(memory.U16(Table(2) + 258) == 1 && memory.U32(Rx) == 0, "guest receives the virtio transport-reset event");
        }

        internal void Send(uint port, uint peer, ushort op, byte[]? payload = null, uint flags = 0)
        {
            payload ??= [];
            var packet = new byte[Header + payload.Length];
            BinaryPrimitives.WriteUInt64LittleEndian(packet, 3);
            BinaryPrimitives.WriteUInt64LittleEndian(packet.AsSpan(8), 2);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(16), peer);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(20), port);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(24), (uint)payload.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(28), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(30), op);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(32), flags);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(36), 256 * 1024);
            payload.CopyTo(packet, Header);
            memory.Copy(Tx, packet, 0, packet.Length, toGuest: true);
            Post(1, Tx, (uint)packet.Length, writable: false, txOrdinal++);
            Check(memory.U16(Table(1) + 258) == txOrdinal, "guest TX completed");
        }

        internal async Task<byte[]> Expect(uint port, uint peer, ushort op)
        {
            // Restrict RX chains so even a small reply must use the real stream segmentation.
            const int room = 19;
            uint used = Table(0) + 256;
            Post(0, Rx, Header + room, writable: true, rxOrdinal);
            await Until(() => { Tick(); return memory.U16(used + 2) == rxOrdinal + 1; });
            int length = (int)memory.U32(used + 8 + 8u * (uint)(rxOrdinal++ % 4));
            Check(length is >= Header and <= Header + room, "valid RX packet size");
            byte[] packet = new byte[length];
            memory.Copy(Rx, packet, 0, length, toGuest: false);
            Check(BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(16)) == port &&
                BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(20)) == peer &&
                BinaryPrimitives.ReadUInt16LittleEndian(packet.AsSpan(30)) == op, $"guest RX port {port}, peer {peer}, op {op}");
            return packet[Header..];
        }

        internal async Task<ulong> Hello(uint peer, uint features, Status expected, uint negotiated)
        {
            Send(VsockDevice.WaylandPort, peer, 1);
            await Expect(VsockDevice.WaylandPort, peer, 2);
            byte[] body = await RoundTrip(VsockDevice.WaylandPort, peer, Message(RequestKind.Hello, seq: 1, epoch: 0, features));
            Check(body.Length == 32 && BinaryPrimitives.ReadUInt32LittleEndian(body) == Wire.Magic &&
                BinaryPrimitives.ReadUInt16LittleEndian(body.AsSpan(24)) == (ushort)expected &&
                BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(28)) == negotiated, "CWLD hello result and negotiated features");
            return BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(16));
        }

        internal static byte[] Frame(byte[] body)
        {
            var frame = new byte[body.Length + 4];
            BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)body.Length);
            body.CopyTo(frame, 4);
            return frame;
        }

        internal async Task<byte[]> RoundTrip(uint port, uint peer, byte[] body)
        {
            byte[] frame = Frame(body);
            Send(port, peer, 5, frame[..2]);
            Send(port, peer, 5, frame[2..]);
            byte[] first = await Expect(port, peer, 5);
            int framedSize = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(first) + 4);
            using var received = new MemoryStream();
            received.Write(first);
            while (received.Length < framedSize) received.Write(await Expect(port, peer, 5));
            Check(received.Length == framedSize, "one stream prefix per response");
            return received.ToArray()[4..];
        }
    }
}
