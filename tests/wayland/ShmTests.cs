// SPDX-License-Identifier: GPL-2.0-or-later
extern alias ChrixBroker;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Chrix.Wayland;
using ChrixBroker::Chrix.Devices;
using ChrixBroker::Chrix.Product;

// The guest is a CWLD driver. From op 25 onwards use the shipping broker queue,
// named pipe, compositor, GuestSurface and software Skia renderer in one process.
static class ShmTests
{
    static void Check(bool ok, string reason) { if (!ok) throw new InvalidOperationException(reason); }

    static void SectionContracts()
    {
        Guid key = Guid.NewGuid();
        Check(PixelSection.Open(Guid.Empty, true) == null && PixelSection.Open(key, false) == null,
            "empty grant and nonexistent section are unavailable");
        using var write = PixelSection.Open(key, true) ?? throw new IOException("missing broker section");
        using var mapping = PixelSection.Open(key, false) ?? throw new IOException("missing presenter view");
        var view = mapping.View;
        Check(write.View.CanWrite && view.CanRead && !view.CanWrite && view.Capacity == Wire.Staging, "read-only presentation view");
        bool refused = false;
        try { view.Write(0, 42); } catch (NotSupportedException) { refused = true; }
        Check(refused && write.View.ReadInt32(0) == 0, "presenter cannot write into the broker's section");
        using var reader = new SectionReader(mapping);
        Check(reader.Rent(-4) == null && reader.Rent(0) == null && reader.Rent(3) == null &&
            reader.Rent(Wire.BufferBytes + 4) == null, "invalid or oversized presentation frame rejected");
        var left = reader.Rent(Wire.BufferBytes) ?? throw new IOException("first frame reservation");
        var right = reader.Rent(Wire.BufferBytes) ?? throw new IOException("second frame reservation");
        Check(left.Offset(0, 4) == 0 && right.Offset(0, 4) == Wire.BufferBytes && reader.Rent(4) == null,
            "non-overlapping reservations obey the full staging budget");
        bool bounded = false;
        try { left.Offset(Wire.BufferBytes - 1, 4); } catch (ArgumentOutOfRangeException) { bounded = true; }
        Check(bounded, "one frame cannot address the following frame");
        left.Return();
        var replacement = reader.Rent(4) ?? throw new IOException("released range unavailable");
        Check(replacement.Offset(0, 4) == 0, "a returned range can be reused");
        right.Return();

        using var writer = new SectionWriter(write);
        writer.CloseName();
        var poll = new Wire.Header(Wire.Major, RequestKind.Poll, 2, 0, 10);
        var packet = new Writer();
        packet.U32(1); packet.U32(1); packet.U32(7); packet.I32(0); packet.I32(4);
        packet.Bytes([(byte)WaylandFlowAction.Keep]); packet.Bytes(Wire.ReplyTo(poll, poll.Epoch, Status.Ok));
        writer.Poll(11, poll, packet.Array());
        bool Send(ulong stream, ulong epoch, uint seq, uint value)
        {
            var w = new Writer();
            w.U32(Wire.Magic); w.U16(Wire.Major); w.U16((ushort)RequestKind.PixelData);
            w.U32(seq); w.U32(1); w.U64(epoch); w.U32(7); w.U16(0); w.U16(0); w.U32(4); w.U32(value);
            return writer.TryWrite(stream, Wire.Decode(w.Span), w.Span);
        }
        Check(!Send(12, 10, 3, 1) && !Send(11, 9, 3, 2) && !Send(11, 10, 5, 3) && view.ReadInt32(0) == 0,
            "wrong stream, stale epoch and skipped sequence do not consume a grant");
        Check(Send(11, 10, 3, 4) && !Send(11, 10, 4, 5) && view.ReadInt32(0) == 4 && writer.Bytes == 4,
            "exactly one write per pixel grant");
        writer.Poll(11, poll, packet.Array());
        writer.Retire(11);
        Check(!Send(11, 10, 3, 6) && view.ReadInt32(0) == 4 && writer.Bytes == 4,
            "closing a stream invalidates outstanding writes before the next grant");
        byte[] malformed = packet.Array();
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(malformed.AsSpan(12), Wire.Staging);
        bool invalid = false;
        try { writer.Poll(11, poll, malformed); } catch (InvalidWire) { invalid = true; }
        Check(invalid && view.ReadInt32(0) == 4, "out-of-bounds poll grant rejected before any write");
        reader.Dispose();
        Check(reader.Rent(4) == null && view.ReadInt32(0) == 4, "retired generation pins outstanding references only");
        replacement.Return();
        Check(!view.CanRead, "last release unmaps retired generation");
    }

    // No UI dispatch is involved in op 25. Consume its deferred reply on the
    // driving thread, yielding while the broker and presenter complete the job.
    static ProtocolTests.Guest Driver(WaylandRuntime broker, ulong stream)
    {
        var session = new ResourceSession(null, null, null, broker.Session, bytes => bytes, wayland: broker.Dispatch);
        byte[] Dispatch(ulong token, uint command, ReadOnlySpan<byte> body)
        {
            byte[] reply = session.Dispatch(WaylandResource.Op, token, command, body.ToArray());
            if (command != WaylandResource.Frame) return reply;
            Check(reply is [1], "broker accepted CWLD job");
            long deadline = Environment.TickCount64 + 3000;
            for (int i = 0; ; i++)
            {
                reply = session.Dispatch(WaylandResource.Op, token, WaylandResource.ReadReply, []);
                if (reply is not [WaylandResource.Deferred]) return reply;
                if (Environment.TickCount64 >= deadline) throw new TimeoutException("broker deferred CWLD reply");
                if (i < 128) Thread.Yield(); else Thread.Sleep(1);
            }
        }
        return new(Dispatch, stream);
    }

    static ProtocolTests.Event Next(ProtocolTests.Guest driver, Func<ProtocolTests.Event, bool> predicate)
    {
        long deadline = Environment.TickCount64 + 3000;
        for (;;)
        {
            int index = driver.Seen.FindIndex(e => e.Kind == EventKind.ClientClosed || predicate(e));
            if (index >= 0)
            {
                var e = driver.Seen[index]; driver.Seen.RemoveAt(index);
                if (e.Kind == EventKind.ClientClosed) throw new IOException($"compositor closed client with {(Status)e.U16(0)}");
                return e;
            }
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("missing compositor event");
            driver.Request(RequestKind.Poll, 0);
        }
    }

    const int Offset = 16;
    static void Setup(ProtocolTests.Guest g, int width, int height, int stride)
    {
        g.Open(Wire.Software | Wire.Clipboard | Wire.TextInput, Wire.Software);
        g.Request(RequestKind.OpenClient, 1);
        g.Native(1, 1, 1, w => w.U32(2));
        g.Bind(1, "wl_compositor", 4, 3);
        g.Bind(3, "wl_shm", 1, 4);
        g.Bind(6, "xdg_wm_base", 3, 5);
        g.Native(3, 0, 1, w => w.U32(10));
        g.Native(5, 2, 1, w => { w.U32(11); w.U32(10); });
        g.Native(11, 1, 1, w => w.U32(12));
        g.Native(10, 6, 1);
        var config = Next(g, e => e.Native(1, 11, 0));
        g.Native(11, 4, 1, w => w.U32(config.U32(16)));
        g.Native(4, 0, 1, w => { w.U32(20); w.I32(Offset + stride * height); }, FdKind.ShmPool, 1);
        g.Native(20, 0, 1, w => { w.U32(21); w.U32(Offset); w.I32(width); w.I32(height); w.I32(stride); w.U32(1); });
        g.Native(20, 1, 1); // Destroying the pool object must leave a live buffer usable.
    }

    static void Commit(ProtocolTests.Guest g, byte[] input, uint callback)
    {
        g.Native(10, 1, 1, w => { w.U32(21); w.U32(0); w.U32(0); });
        g.Native(10, 3, 1, w => w.U32(callback));
        g.Native(10, 6, 1);
        int filled = 0;
        while (filled < input.Length)
        {
            var ask = Next(g, e => e.Kind == EventKind.ReadPixels || e.Native(1, 21, 0) || e.Native(1, callback, 0));
            int n = Math.Min(Wire.PixelChunk, input.Length - filled);
            Check(ask.Kind == EventKind.ReadPixels && ask.Client == 1 && ask.U32(4) == 1 && ask.U64(8) == (ulong)(Offset + filled) && ask.U32(16) == n,
                "every read covers the next pool range before release and callback");
            g.Request(RequestKind.PixelData, 1, w =>
            {
                w.U32(ask.U32(0)); w.U16(0); w.U16(0); w.I32(n); w.Bytes(input.AsSpan(filled, n));
            });
            filled += n;
        }
        _ = Next(g, e => e.Native(1, 21, 0));
        _ = Next(g, e => e.Native(1, callback, 0));
        Check(!g.Seen.Any(e => e.Kind == EventKind.ReadPixels || e.Native(1, 21, 0)), "one complete buffer release per commit");
        g.Seen.Clear();
    }

    enum Route { Copy, OldPresenter, Section }
    sealed record Result(string Path, int Width, int Height, int Frames, long PixelBytes, long SectionBytes,
        long PipePixelBytes, long SectionDraws, long ProcessAllocatedBytes, double TransferMs, double SkiaMs, string RenderedSha256);

    static void Pattern(int index, byte[] input, byte[] expected, int width, int height, int stride)
    {
        // Different corners, rows, frames and channels. XRGB has deliberately
        // non-opaque padding, which must never become transparency on screen.
        input.AsSpan().Fill(0x77);
        for (int y = 0; y < height; y++)
        {
            var row = input.AsSpan(y * stride, width * 4);
            for (int i = 0; i < row.Length; i += 4)
            {
                row[i] = (byte)(i / 4 + index * 11);
                row[i + 1] = (byte)(y + index * 17);
                row[i + 2] = (byte)(i / 4 + y + index * 29);
                row[i + 3] = (byte)(i + y);
            }
            var output = expected.AsSpan(y * row.Length, row.Length);
            row.CopyTo(output);
            for (int i = 3; i < output.Length; i += 4) output[i] = 255;
        }
    }

    static void VerifyFrame(WaylandScene scene, RenderTargetBitmap bitmap, byte[] expected, byte[] rendered, bool shared)
    {
        int stride = bitmap.PixelSize.Width * 4;
        Check(scene.Width == bitmap.PixelSize.Width && scene.Height == bitmap.PixelSize.Height && scene.Layers.Length == 1 &&
            scene.Layers[0].Pixels.IsShared == shared && (scene.Layers[0].Pixels.Data == null) == shared,
            "frame backing matches the negotiated path");
        for (int y = 0; y < scene.Height; y++)
            scene.Layers[0].ReadRow(y, rendered.AsSpan(y * stride, stride));
        Check(rendered.AsSpan().SequenceEqual(expected), "committed scene matches the complete XRGB source");
        Array.Clear(rendered);
        var pin = GCHandle.Alloc(rendered, GCHandleType.Pinned);
        try { bitmap.CopyPixels(new PixelRect(bitmap.PixelSize), pin.AddrOfPinnedObject(), rendered.Length, stride); }
        finally { pin.Free(); }
        if (bitmap.Format == PixelFormat.Rgba8888)
            for (int i = 0; i < rendered.Length; i += 4) (rendered[i], rendered[i + 2]) = (rendered[i + 2], rendered[i]);
        if (!rendered.AsSpan().SequenceEqual(expected))
        {
            int at = 0;
            while (rendered[at] == expected[at]) at++;
            throw new InvalidOperationException($"Skia pixel ({at % stride / 4},{at / stride}) channel {at % 4} was {rendered[at]}, expected {expected[at]}, shared={shared}");
        }
    }

    static async Task Until(Func<bool> predicate, string reason)
    {
        long deadline = Environment.TickCount64 + 3000;
        while (!predicate()) { Check(Environment.TickCount64 < deadline, reason); await Task.Delay(5); }
    }

    static async Task<Result> Exercise(WaylandRuntime broker, string instance, string run, Route route,
        int width, int height, int padding, int frames, ulong stream)
    {
        const string setting = "CHRIX_NO_WAYLAND_SECTION";
        string? previous = Environment.GetEnvironmentVariable(setting);
        Outcome grant;
        try
        {
            Environment.SetEnvironmentVariable(setting, route == Route.Copy ? "1" : null);
            grant = broker.Present("attach");
        }
        finally { Environment.SetEnvironmentVariable(setting, previous); }
        Check(grant.Exit == 0, "broker granted a presentation lease");
        var info = JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(grant.Base64));
        Guid lease = info.GetProperty("lease").GetGuid(), key = info.GetProperty("pixelSection").GetGuid();
        uint generation = info.GetProperty("leaseGeneration").GetUInt32();
        bool shared = route == Route.Section;
        Check(info.GetProperty("resourceSession").GetGuid() == broker.Session && (key != Guid.Empty) == (route != Route.Copy),
            "section offer follows the per-lease switch");
        using var endpoint = new WaylandEndpoint(instance, run, broker.Session, generation);
        using var display = endpoint.Attach();
        using var stop = new CancellationTokenSource();
        string pipe = WaylandPresentationChannel.Name(instance, run, lease);
        // An old presenter ignores the optional grant and responds with the 15-byte status.
        var server = WaylandPresentationServer.ServeAsync(endpoint, broker.Session, pipe, stop.Token, shared ? key : Guid.Empty);
        GuestSurface? surface = null;
        WaylandScene? first = null;
        try
        {
            await Until(() => broker.Status.Attached, "broker did not connect to the presentation pipe");
            var driver = Driver(broker, stream);
            int stride = width * 4 + padding;
            Setup(driver, width, height, stride);
            Check((driver.Epoch >> 32) == generation && endpoint.GetState().FeatureBits == Wire.Software,
                "CWLD v1 keeps its feature mask and presentation generation");
            var input = new byte[stride * height];
            var expected = new byte[width * 4 * height];
            var rendered = new byte[expected.Length];
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long allocated = 0, transfer = 0, draw = 0, before = 0, draws = 0;
            byte[]? firstRow = null;
            using (var target = new RenderTargetBitmap(new(width, height), new Vector(96, 96)))
            {
                // Warm both routes with a complete frame. Generate and check the
                // data outside timed regions so a missed draw cannot look faster.
                for (int frame = 0; frame <= frames; frame++)
                {
                    Pattern(frame, input, expected, width, height, stride);
                    long startBytes = GC.GetTotalAllocatedBytes(precise: true);
                    long start = Stopwatch.GetTimestamp();
                    Commit(driver, input, (uint)(30 + frame));
                    long ready = Stopwatch.GetTimestamp();
                    if (surface == null)
                    {
                        surface = new GuestSurface(display.Windows.Single());
                        surface.SetActive(true);
                        surface.Measure(new Size(width, height));
                        surface.Arrange(new Rect(0, 0, width, height));
                    }
                    long observed = Interlocked.Read(ref GuestSurface.SectionDraws);
                    using (var context = target.CreateDrawingContext()) surface.Render(context);
                    long painted = Stopwatch.GetTimestamp();
                    long count = Interlocked.Read(ref GuestSurface.SectionDraws) - observed;
                    Check(count == (shared ? 1 : 0), "Skia must render exactly the selected path");
                    if (frame > 0)
                    {
                        draws += count;
                        transfer += ready - start;
                        draw += painted - ready;
                        allocated += GC.GetTotalAllocatedBytes(precise: true) - startBytes;
                    }
                    else
                    {
                        before = broker.SectionBytes;
                        first = surface.Window.AcquireScene() ?? throw new IOException("missing initial scene");
                        firstRow = expected[..(width * 4)];
                        Check(before == (shared ? input.Length : 0), "warmup traversed the requested path");
                        int charged = input.Length + (shared ? 0 : ((width * 4 + 255) & ~255) * height);
                        using var rest = surface.Window.ReservePresentationBytes(Wire.Staging - charged);
                        using var excess = surface.Window.ReservePresentationBytes(1);
                        Check(rest != null && excess == null, "staging charges the frame once and any separate presentation bitmap");
                    }
                    using var scene = surface.Window.AcquireScene() ?? throw new IOException("missing committed scene");
                    VerifyFrame(scene, target, expected, rendered, shared);
                    if (frame > 0) hash.AppendData(rendered);
                }
            }
            long sent = (long)frames * input.Length, section = broker.SectionBytes - before;
            Check(section == (shared ? sent : 0), "every pixel chunk used the negotiated transport");
            var window = surface!.Window;
            // The private section completion prefix must remain invalid as a CWLD v1 guest request.
            var forged = driver.Exchange(RequestKind.PixelData, 1, w => { w.U32(1); w.U16(0); w.U16(0); w.U32(4); });
            Check(forged is [(byte)WaylandFlowAction.Reset], "a header without guest pixels cannot claim an internal receipt");
            surface.SetActive(false);
            Check(broker.Present($"detach:{lease:N}").Exit == 0, "lease retired");
            await server.WaitAsync(TimeSpan.FromSeconds(3));
            Check(!window.IsAlive && window.AcquireScene() == null && !broker.Status.Attached && broker.SectionBytes == 0,
                "detach revoked the window and broker generation");
            var stale = first!.Layers[0];
            stale.ReadRow(0, rendered);
            Check(rendered.AsSpan(0, width * 4).SequenceEqual(firstRow), "held first scene survived replacement and detach");
            first.Dispose();
            await Until(() =>
            {
                using var all = window.ReservePresentationBytes(Wire.Staging);
                return all != null;
            }, "staging budget leaked after the scene and renderer released their references");
            if (shared)
            {
                bool rejected = false;
                try { stale.ReadRow(0, rendered); } catch (ObjectDisposedException) { rejected = true; }
                Check(rejected, "stale layer must not read a released range");
            }
            return new(route.ToString(), width, height, frames, sent, section, sent - section, draws, allocated,
                1000d * transfer / Stopwatch.Frequency, 1000d * draw / Stopwatch.Frequency,
                Convert.ToHexString(hash.GetHashAndReset()));
        }
        finally
        {
            first?.Dispose(); surface?.SetActive(false);
            await stop.CancelAsync();
            await server.WaitAsync(TimeSpan.FromSeconds(3));
        }
    }

    internal static async Task Run()
    {
        if (!OperatingSystem.IsWindows()) return;
        SectionContracts();
        string instance = Guid.NewGuid().ToString("N"), run = Guid.NewGuid().ToString("N");
        using var broker = new WaylandRuntime(instance, run, enabled: true, clipboardText: false);
        // Padded stride across two pixel chunks. Keep the same worker so stale
        // callbacks or unretired leases can interfere with the next generation.
        var old = await Exercise(broker, instance, run, Route.OldPresenter, 320, 200, 12, 2, 1);
        var next = await Exercise(broker, instance, run, Route.Section, 320, 200, 12, 2, 2);
        Check(old.RenderedSha256 == next.RenderedSha256, "fallback and shared presentation agree");
        Console.WriteLine("PASS wl_shm negotiated section, old presenter fallback, read-only view, budget, generations and exact Skia pixels");
    }

    internal static async Task Benchmark(int frames)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("The section benchmark requires Windows.");
        string instance = Guid.NewGuid().ToString("N"), run = Guid.NewGuid().ToString("N");
        using var broker = new WaylandRuntime(instance, run, enabled: true, clipboardText: false);
        var copy = await Exercise(broker, instance, run, Route.Copy, 1920, 1080, 0, frames, 1);
        var section = await Exercise(broker, instance, run, Route.Section, 1920, 1080, 0, frames, 2);
        Check(copy.RenderedSha256 == section.RenderedSha256, "1080p A/B rendered frame hashes differ");
        Console.WriteLine(JsonSerializer.Serialize(new { benchmark = "wl_shm-op25-skia", warmupFramesPerPath = 1, copy, section }));
    }
}
