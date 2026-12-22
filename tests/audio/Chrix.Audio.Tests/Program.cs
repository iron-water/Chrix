// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text.Json;
using Chrix.Audio;

static class Program
{
    static int failures;
    static void Check(bool condition, string name)
    {
        if (condition) { Console.WriteLine($"  ok  {name}"); return; }
        Console.Error.WriteLine($"FAIL  {name}");
        failures++;
    }

    static byte[] HelloFrame(uint seq = 1, ulong epoch = 0, uint rate = 48000, ushort channels = 2,
        ushort format = 1, uint features = 3, uint chunk = 2400, ushort major = 1)
    {
        byte[] frame = new byte[24 + 16];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, Wire.Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4), major);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6), (ushort)AudioRequestKind.Hello);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8), seq);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(16), epoch);
        var body = frame.AsSpan(24);
        BinaryPrimitives.WriteUInt32LittleEndian(body, rate);
        BinaryPrimitives.WriteUInt16LittleEndian(body[4..], channels);
        BinaryPrimitives.WriteUInt16LittleEndian(body[6..], format);
        BinaryPrimitives.WriteUInt32LittleEndian(body[8..], features);
        BinaryPrimitives.WriteUInt32LittleEndian(body[12..], chunk);
        return frame;
    }

    static byte[] SimpleFrame(AudioRequestKind kind, uint seq, ulong epoch, byte[]? pcm = null)
    {
        int n = pcm?.Length ?? 0;
        byte[] frame = new byte[24 + n];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, Wire.Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4), Wire.Major);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6), (ushort)kind);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8), seq);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(16), epoch);
        pcm?.CopyTo(frame.AsSpan(24));
        return frame;
    }

    sealed class Reply
    {
        public AudioStatus Status;
        public int EventCount;
        public uint Value;
        public ulong Epoch;
        public uint Seq;
        public uint Rate, Chunk, RenderFrames, CaptureFrames;
        public ushort Channels, Format;
        public List<(AudioEventKind Kind, byte[] Payload)> Events = [];
    }

    static Reply ParseReply(ReadOnlySpan<byte> frame, bool hello = false)
    {
        var view = default(AudioReplyView);
        if (!WireReply.TryParse(frame, out view)) throw new InvalidDataException("bad reply frame");
        var r = new Reply { Status = view.Status, EventCount = view.EventCount, Value = view.Value, Epoch = view.Epoch, Seq = view.Seq };
        var body = frame[Wire.HeaderBytes..];
        int at = Wire.ReplyFixed;
        if (hello && view.Status == AudioStatus.Ok && body.Length >= Wire.HelloReplyBytes)
        {
            r.Rate = BinaryPrimitives.ReadUInt32LittleEndian(body[8..]);
            r.Channels = BinaryPrimitives.ReadUInt16LittleEndian(body[12..]);
            r.Format = BinaryPrimitives.ReadUInt16LittleEndian(body[14..]);
            r.Chunk = BinaryPrimitives.ReadUInt32LittleEndian(body[16..]);
            r.RenderFrames = BinaryPrimitives.ReadUInt32LittleEndian(body[20..]);
            r.CaptureFrames = BinaryPrimitives.ReadUInt32LittleEndian(body[24..]);
            at = Wire.HelloReplyBytes;
        }
        for (int i = 0; i < view.EventCount; i++)
        {
            var kind = (AudioEventKind)BinaryPrimitives.ReadUInt16LittleEndian(body[at..]);
            int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(body[(at + 4)..]);
            r.Events.Add((kind, body.Slice(at + Wire.EventHeader, len).ToArray()));
            at += Wire.EventHeader + len;
        }
        if (at != body.Length) throw new InvalidDataException("reply trailing bytes");
        return r;
    }

    // Tests never open the host microphone: the probe is masked to the playback endpoint.
    static AudioProbeResult PlaybackOnly(AudioProbeResult probe) =>
        probe with { Caps = probe.Caps & AudioDeviceCaps.Playback, CaptureId = "", CaptureMix = null };

    // Synthetic two-way capability used only when no guest session is negotiated.
    static AudioProbeResult BothCaps(string reason = "") =>
        new(AudioDeviceCaps.Playback | AudioDeviceCaps.Capture, "", "", null, null, reason);

    // ---- 1. codec cross-check against api/audio-v1/vectors.json -------------------------------
    static void Vectors()
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors.json")));
        var frames = doc.RootElement.GetProperty("frames");
        int decoded = 0, verified = 0;
        foreach (var entry in frames.EnumerateObject())
        {
            var hex = entry.Value.GetProperty("hex").GetString()!.Replace(" ", "");
            byte[] data = Convert.FromHexString(hex);
            byte[] frame = data[4..];
            string direction = entry.Value.GetProperty("direction").GetString()!;
            if (direction == "guestToHost")
            {
                var req = Wire.DecodeRequest(frame);
                decoded++;
                if (entry.Value.GetProperty("expect").TryGetProperty("body", out var body) && body.TryGetProperty("frames", out var fr))
                    Check(fr.GetInt32() == req.Pcm.Length / 4, $"vector {entry.Name} play frames");
                verified++;
            }
            else
            {
                Check(WireReply.TryParse(frame, out var view), $"vector {entry.Name} reply parses");
                var expect = entry.Value.GetProperty("expect");
                if (expect.TryGetProperty("body", out var body))
                {
                    Check(view.Status == (AudioStatus)body.GetProperty("status").GetInt32(), $"vector {entry.Name} status");
                    if (body.TryGetProperty("eventCount", out var ec)) Check(view.EventCount == ec.GetInt32(), $"vector {entry.Name} events");
                    if (body.TryGetProperty("value", out var val)) Check(view.Value == (uint)val.GetInt32(), $"vector {entry.Name} value");
                }
                decoded++;
                verified++;
            }
        }
        Check(decoded == frames.EnumerateObject().Count() && verified == decoded, "all wire vectors decoded by C#");

        var invalid = doc.RootElement.GetProperty("invalidFrames");
        int rejected = 0, guestInvalid = 0;
        foreach (var entry in invalid.EnumerateObject())
        {
            if (entry.Value.GetProperty("direction").GetString() != "guestToHost") continue;
            guestInvalid++;
            byte[] data = Convert.FromHexString(entry.Value.GetProperty("hex").GetString()!.Replace(" ", ""));
            try { Wire.DecodeRequest(data[4..]); }
            catch (InvalidAudioWire) { rejected++; }
        }
        Check(guestInvalid > 0 && rejected == guestInvalid, $"rejected {rejected}/{guestInvalid} invalid guest frames");
    }

    // ---- 2. lease / endpoint state machine ------------------------------------------------------
    static void StateMachine()
    {
        string instance = new('1', 32), run = new('2', 32);
        Guid auth = Guid.NewGuid();
        using var endpoint = new AudioEndpoint(instance, run, auth);
        var port = new AudioResourcePort(endpoint, auth);

        Check(port.Dispatch(1, (uint)AudioResourceCommand.Open, [])[0] == 0, "no lease refuses open");
        Check(endpoint.GetState() == default, "no state before attach");

        var lease = endpoint.Attach(AudioDeviceCaps.Playback | AudioDeviceCaps.Capture);
        Check(port.Dispatch(2, (uint)AudioResourceCommand.Open, [])[0] == 1, "open after attach");
        Check(new AudioResourcePort(endpoint, Guid.NewGuid()).Dispatch(3, (uint)AudioResourceCommand.Open, [])[0] == 0,
            "foreign resource session cannot open");
        Check(endpoint.GetState().Caps == (AudioDeviceCaps.Playback | AudioDeviceCaps.Capture), "state exposes attached lease caps");

        // Version-mismatch hello is answered and retires the flow without granting an epoch.
        Check(port.Dispatch(3, (uint)AudioResourceCommand.Open, [])[0] == 1, "open stream 3");
        var vreply = port.Dispatch(3, (uint)AudioResourceCommand.Frame, HelloFrame(seq: 1, major: 2));
        Check(vreply[0] == (byte)AudioFlowAction.ReplyThenReset, "new-major hello is terminal");
        var vm = ParseReply(vreply.AsSpan(1));
        Check(vm.Status == AudioStatus.VersionMismatch && vm.Epoch == 0, "versionMismatch reply");
        Check(port.Dispatch(3, (uint)AudioResourceCommand.IsOpen, [])[0] == 0, "flow retired after versionMismatch");

        // Successful hello on stream 2.
        var hello = port.Dispatch(2, (uint)AudioResourceCommand.Frame, HelloFrame());
        Check(hello[0] == (byte)AudioFlowAction.Keep, "hello keeps the flow");
        var h = ParseReply(hello.AsSpan(1), hello: true);
        Check(h.Status == AudioStatus.Ok && h.Value == 3 && h.Epoch != 0, "hello negotiated playback+capture");
        Check(h.Rate == 48000 && h.Channels == 2 && h.Format == 1, "hello echoes format");
        Check(h.Chunk == 2400 && h.RenderFrames == 48000 && h.CaptureFrames == 4800, "hello host parameters");
        ulong epoch = h.Epoch;
        Check(endpoint.GetState() is { Attached: true, Connected: true, FeatureBits: 3 } s && s.QueuedRenderFrames == 0, "state after hello");

        // Busy: a second stream cannot start while this lease has an active relay.
        Check(port.Dispatch(4, (uint)AudioResourceCommand.Open, [])[0] == 1, "open stream 4");
        var busy = ParseReply(port.Dispatch(4, (uint)AudioResourceCommand.Frame, HelloFrame(seq: 1)).AsSpan(1));
        Check(busy.Status == AudioStatus.Busy, "second hello busy");

        // Play window accounting.
        byte[] chunk = new byte[16384 * 4];
        var p1 = ParseReply(port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Play, 2, epoch, chunk)).AsSpan(1));
        Check(p1.Status == AudioStatus.Ok && p1.Value == 48000 - 16384, "first fill free frames");
        var p2 = ParseReply(port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Play, 3, epoch, chunk)).AsSpan(1));
        Check(p2.Status == AudioStatus.Ok && p2.Value == 48000 - 32768, "second fill free frames");
        byte[] tooBig = new byte[16000 * 4];
        var p3raw = port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Play, 4, epoch, tooBig));
        var p3 = ParseReply(p3raw.AsSpan(1));
        Check(p3.Status == AudioStatus.Limit && p3.Value == 48000 - 32768, "over-window play is limit with current free");
        Check(p3raw[0] == (byte)AudioFlowAction.Keep, "limit keeps the flow");

        // The host backend drains the render queue through the lease.
        byte[] sink = new byte[4096];
        int drained = lease.TakeRender(sink);
        Check(drained == 4096, "lease drains render PCM");
        var p4 = ParseReply(port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Play, 5, epoch, new byte[4])).AsSpan(1));
        Check(p4.Status == AudioStatus.Ok && p4.Value == 48000 - 32768 + 4096 / 4 - 1, "free frames after drain");

        // Capture events flow host -> guest through poll.
        byte[] cap = [0x10, 0, 0x20, 0, 0x30, 0, 0x40, 0];
        Check(lease.PushCapture(cap), "host pushes capture PCM");
        var pollRaw = port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Poll, 6, epoch));
        var poll = ParseReply(pollRaw.AsSpan(1));
        Check(poll.Status == AudioStatus.Ok && poll.EventCount == 1 && poll.Events[0].Kind == AudioEventKind.CaptureData &&
              poll.Events[0].Payload.AsSpan().SequenceEqual(cap), "poll delivers captureData");
        Check(poll.Value == 48000 - 32768 + 4096 / 4 - 1, "poll reply also reports the render window");
        var pollEmpty = ParseReply(port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Poll, 7, epoch)).AsSpan(1));
        Check(pollEmpty.Status == AudioStatus.Ok && pollEmpty.EventCount == 0, "empty poll");

        // Stale seq resets the transport without a reply.
        var stale = port.Dispatch(2, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Poll, 7, epoch));
        Check(stale[0] == (byte)AudioFlowAction.Reset && stale.Length == 1, "duplicate seq resets");

        // Reopen and revoke: the next poll gets the stopped(revoked) event, then the flow is gone.
        Check(port.Dispatch(5, (uint)AudioResourceCommand.Open, [])[0] == 1, "open stream 5 after reset");
        var h2 = ParseReply(port.Dispatch(5, (uint)AudioResourceCommand.Frame, HelloFrame(seq: 1)).AsSpan(1), hello: true);
        Check(h2.Status == AudioStatus.Ok && h2.Epoch > epoch, "replacement hello gets a fresh epoch");
        lease.Dispose();
        Check(endpoint.GetState() == default, "state cleared after revoke");
        var revoked = port.Dispatch(5, (uint)AudioResourceCommand.Frame, SimpleFrame(AudioRequestKind.Poll, 2, h2.Epoch));
        Check(revoked[0] == (byte)AudioFlowAction.ReplyThenReset, "revoked poll is terminal");
        var rev = ParseReply(revoked.AsSpan(1));
        Check(rev.Status == AudioStatus.Ok && rev.EventCount == 1 && rev.Events[0].Kind == AudioEventKind.Stopped &&
              BinaryPrimitives.ReadUInt16LittleEndian(rev.Events[0].Payload) == (ushort)AudioStatus.Revoked, "stopped(revoked) event");
        Check(port.Dispatch(5, (uint)AudioResourceCommand.IsOpen, [])[0] == 0, "flow closed after revoked reply");

        // Unavailable: a lease attached with Caps=None answers unavailable, never a hang.
        var auth2 = Guid.NewGuid();
        using var endpoint2 = new AudioEndpoint(instance, new string('2', 31) + "3", auth2);
        var none = endpoint2.Attach(AudioDeviceCaps.None);
        var port2 = new AudioResourcePort(endpoint2, auth2);
        Check(port2.Dispatch(9, (uint)AudioResourceCommand.Open, [])[0] == 1, "open for unavailable test");
        var noneHello = ParseReply(port2.Dispatch(9, (uint)AudioResourceCommand.Frame, HelloFrame()).AsSpan(1), hello: true);
        Check(noneHello.Status == AudioStatus.Unavailable && noneHello.Epoch == 0, "no device -> unavailable");
        Check(endpoint2.GetState().Caps == AudioDeviceCaps.None, "unavailable lease reports zero caps");

        // Unsupported: playback-only device rejects a capture-only hello, masks playback+capture to playback.
        var auth3 = Guid.NewGuid();
        using var endpoint3 = new AudioEndpoint(instance, new string('2', 31) + "4", auth3);
        var only = endpoint3.Attach(AudioDeviceCaps.Playback);
        var port3 = new AudioResourcePort(endpoint3, auth3);
        Check(port3.Dispatch(1, (uint)AudioResourceCommand.Open, [])[0] == 1, "open for unsupported test");
        var capOnly = ParseReply(port3.Dispatch(1, (uint)AudioResourceCommand.Frame, HelloFrame(features: 2)).AsSpan(1), hello: true);
        Check(capOnly.Status == AudioStatus.Unsupported, "capture-only hello on playback-only device -> unsupported");
        Check(port3.Dispatch(2, (uint)AudioResourceCommand.Open, [])[0] == 1, "open stream 2 for masking test");
        var masked = ParseReply(port3.Dispatch(2, (uint)AudioResourceCommand.Frame, HelloFrame(features: 3)).AsSpan(1), hello: true);
        Check(masked.Status == AudioStatus.Ok && masked.Value == 1 && masked.CaptureFrames == 0, "features masked by device caps");

        // Hello timeout: an opened flow without hello disappears after 5s.
        var auth4 = Guid.NewGuid();
        using var endpoint4 = new AudioEndpoint(instance, new string('2', 31) + "5", auth4);
        var l4 = endpoint4.Attach(AudioDeviceCaps.Playback);
        var port4 = new AudioResourcePort(endpoint4, auth4);
        Check(port4.Dispatch(1, (uint)AudioResourceCommand.Open, [])[0] == 1, "open for timeout test");
        Thread.Sleep(Wire.HelloTimeoutMs + 200);
        Check(port4.Dispatch(1, (uint)AudioResourceCommand.IsOpen, [])[0] == 0, "hello timeout closes the flow");
    }

    // ---- 3. runtime + presentation pipe + host round trip (playback only) ----------------------
    static void RuntimeRoundtrip()
    {
        string instance = new('a', 32), run = new('b', 32);
        var probe = PlaybackOnly(WasapiProbe.Probe());
        Console.WriteLine($"  probe (playback only): caps={probe.Caps} render={probe.RenderId} mix={probe.RenderMix} reason={probe.Reason}");
        using var runtime = new AudioRuntime(instance, run, enabled: true);

        var grantResult = runtime.Present("attach");
        Check(grantResult.Exit == 0 && grantResult.Base64.Length > 0, "runtime grants a lease");
        var grant = AudioGrant.Parse(grantResult.Base64);
        Check(grant.InstanceId == instance && grant.RunId == run && grant.LeaseGeneration == 1, "grant identity");
        Check(!grant.Capture, "grant does not include capture by default");

        var host = AudioHost.Start(grant, probe);
        try
        {
            // The runtime samples the presenter's attached status over the private pipe.
            for (int i = 0; i < 300 && !runtime.Status.Attached; i++) Thread.Sleep(10);
            Check(runtime.Status.Attached, "runtime sampled attached status over the pipe");
            Check(runtime.Status.Caps == AudioDeviceCaps.Playback, "status carries the lease caps");
            // Guest opens the device stream and asks for the protocol.
            Check(runtime.Dispatch(1, AudioResource.Open, [])[0] == 1, "runtime opens stream 1");
            Check(runtime.Dispatch(1, AudioResource.Frame, HelloFrame())[0] == 1, "runtime queues hello");
            var helloReply = WaitReply(runtime, 1, out var action);
            Check(action == AudioFlowAction.Keep, "hello reply action");
            var h = ParseReply(helloReply!, hello: true);
            Check(probe.Available ? h.Status == AudioStatus.Ok : h.Status == AudioStatus.Unavailable, "hello status follows real device probe");
            Check(probe.Available ? h.Value == ((uint)probe.Caps & 3) : h.Value == 0, "negotiated features equal device caps");
            if (!probe.Available)
            {
                Console.WriteLine("  skipped streaming asserts: this host has no WASAPI endpoint");
                return;
            }
            Check(host.Available, "host reports available");
            ulong epoch = h.Epoch;

            // Stream 1200 frames (25ms at 48k) of ramp PCM and wait for WASAPI to consume it.
            int channels = h.Channels;
            int frames = 1200;
            byte[] pcm = new byte[frames * channels * 2];
            for (int i = 0; i < frames * channels; i++) BinaryPrimitives.WriteInt16LittleEndian(pcm.AsSpan(i * 2), (short)((i * 37) & 0x3FFF));
            Check(runtime.Dispatch(1, AudioResource.Frame, SimpleFrame(AudioRequestKind.Play, 2, epoch, pcm))[0] == 1, "queue play");
            var playReply = WaitReply(runtime, 1, out var playAction);
            var pr = ParseReply(playReply!);
            Check(playAction == AudioFlowAction.Keep && pr.Status == AudioStatus.Ok && pr.Value < h.RenderFrames, "play accepted with reduced free window");

            long rendered = 0;
            for (int i = 0; i < 300 && rendered < frames; i++)
            {
                Thread.Sleep(10);
                rendered = host.Engine.RenderedFrames;
            }
            Check(rendered >= frames, $"WASAPI render consumed queued PCM ({rendered} frames)");
            Check(host.Engine.Failure is null, "engine did not fail");

            // Poll and then revoke through the broker control path.
            Check(runtime.Dispatch(1, AudioResource.Frame, SimpleFrame(AudioRequestKind.Poll, 3, epoch))[0] == 1, "queue poll");
            var pollReply = WaitReply(runtime, 1, out _);
            Check(ParseReply(pollReply!).Status == AudioStatus.Ok, "poll ok");
            Check(host.Engine.CapturedFrames == 0, "capture stream was never opened in the default playback-only session");

            var end = runtime.Present("detach:" + grant.Lease.ToString("N"));
            Check(end.Exit == 0, "runtime detaches the lease");
            for (int i = 0; i < 300 && host.Lease.Valid; i++) Thread.Sleep(10);
            Check(!host.Lease.Valid, "host lease invalid after detach");
            var after = WaitReply(runtime, 1, out var afterAction, allowReset: true);
            if (after != null)
            {
                var ar = ParseReply(after);
                Check(afterAction == AudioFlowAction.ReplyThenReset &&
                      (ar.Status == AudioStatus.Revoked ||
                       (ar.EventCount == 1 && ar.Events[0].Kind == AudioEventKind.Stopped)), "revoked terminal reply");
            }
            else Check(afterAction == AudioFlowAction.Reset, "revoked flow reset");
            Check(host.Status.Attached == false, "host status cleared");
        }
        finally
        {
            host.DisposeAsync().AsTask().GetAwaiter().GetResult();
            runtime.Dispose();
        }
    }

    static byte[]? WaitReply(AudioRuntime runtime, ulong stream, out AudioFlowAction action, bool allowReset = false)
    {
        var deadline = Environment.TickCount64 + 3000;
        while (Environment.TickCount64 < deadline)
        {
            byte[] r = runtime.Dispatch(stream, AudioResource.ReadReply, []);
            if (r.Length == 1 && r[0] == AudioResource.Deferred) { Thread.Sleep(5); continue; }
            action = (AudioFlowAction)r[0];
            if (r.Length == 1) return null;
            return r[1..];
        }
        throw new TimeoutException(allowReset ? "no terminal reply" : "no reply before timeout");
    }

    // ---- 4. explicit unavailable path -----------------------------------------------------------
    static void Unavailable()
    {
        string instance = new('c', 32), run = new('d', 32);
        var probe = new AudioProbeResult(AudioDeviceCaps.None, "", "", null, null, "no audio endpoint (fixture)");
        using var runtime = new AudioRuntime(instance, run);
        var grant = AudioGrant.Parse(runtime.Present("attach").Base64);
        var host = AudioHost.Start(grant, probe);
        try
        {
            Check(!host.Available, "fixture host reports unavailable");
            Check(host.Caps == AudioDeviceCaps.None, "unavailable host announces no caps");
            for (int i = 0; i < 300 && !runtime.Status.Attached; i++) Thread.Sleep(10);
            Check(runtime.Status.Attached, "unavailable host still attaches a lease");
            Check(runtime.Status.Caps == AudioDeviceCaps.None, "runtime status reports zero caps (explicit unavailable feedback)");
            Check(runtime.Dispatch(1, AudioResource.Open, [])[0] == 1, "open stream");
            runtime.Dispatch(1, AudioResource.Frame, HelloFrame());
            var reply = WaitReply(runtime, 1, out var action);
            var r = ParseReply(reply!, hello: true);
            Check(action == AudioFlowAction.ReplyThenReset && r.Status == AudioStatus.Unavailable && r.Epoch == 0,
                "hello answers unavailable and retires the flow");
            Check(host.Engine.Running == false || host.Engine.Failure is null, "engine idle without a device");
            Check(runtime.Status.Connected == false || runtime.Status.FeatureBits == 0, "no stream connected on unavailable");
        }
        finally { host.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    }

    // ---- 5. direct WASAPI engine exercise (render only; microphone is never opened) --------------
    static void WasapiDirect()
    {
        var probe = PlaybackOnly(WasapiProbe.Probe());
        Console.WriteLine($"  probe again (playback only): caps={probe.Caps} render={probe.RenderMix}");
        if (!probe.Available)
        {
            Console.WriteLine("  skipped direct WASAPI exercise: no playback endpoint on this host");
            return;
        }
        string instance = new('e', 32), run = new('f', 32);
        var auth = Guid.NewGuid();
        using var endpoint = new AudioEndpoint(instance, run, auth);
        var lease = endpoint.Attach(probe.Caps);
        using var engine = new WasapiAudioEngine(lease);
        var port = new AudioResourcePort(endpoint, auth);
        Check(port.Dispatch(1, (uint)AudioResourceCommand.Open, [])[0] == 1, "open for direct engine");
        var reply = ParseReply(port.Dispatch(1, (uint)AudioResourceCommand.Frame, HelloFrame()).AsSpan(1), hello: true);
        Check(reply.Status == AudioStatus.Ok && reply.Value == 1, "hello ok for direct engine (playback only)");
        engine.Start();
        byte[] pcm = new byte[4800 * reply.Channels * 2]; // 100ms
        for (int i = 0; i < 4800 * reply.Channels; i++) BinaryPrimitives.WriteInt16LittleEndian(pcm.AsSpan(i * 2), (short)((i * 53) & 0x1FFF));
        uint seq = 2;
        var deadline = Environment.TickCount64 + 1500;
        while (Environment.TickCount64 < deadline)
        {
            _ = ParseReply(port.Dispatch(1, (uint)AudioResourceCommand.Frame,
                SimpleFrame(AudioRequestKind.Play, seq++, reply.Epoch, pcm)).AsSpan(1));
            Thread.Sleep(10);
            if (engine.RenderedFrames > 4800) break;
        }
        Check(engine.RenderedFrames > 0, $"direct engine rendered frames ({engine.RenderedFrames})");
        Check(engine.Failure is null, "direct engine no failure");
        Check(engine.CapturedFrames == 0, "direct engine never opened the capture endpoint");
        lease.Dispose();
    }

    // ---- 6. capture opt-in: microphone is never negotiated by default ---------------------------
    static void CaptureOptIn()
    {
        string instance = new string('e', 31) + "1", run = new string('f', 31) + "1";
        using (var runtime = new AudioRuntime(instance, run, enabled: true))
        {
            var grant = AudioGrant.Parse(runtime.Present("attach").Base64);
            Check(!grant.Capture, "default grant has no capture");
            var host = AudioHost.Start(grant, BothCaps());
            try
            {
                Check(host.Caps == AudioDeviceCaps.Playback, "default lease masks capture out of the probe caps");
                for (int i = 0; i < 300 && !runtime.Status.Attached; i++) Thread.Sleep(10);
                Check(runtime.Dispatch(1, AudioResource.Open, [])[0] == 1, "open stream for masking check");
                Check(runtime.Dispatch(1, AudioResource.Frame, HelloFrame(features: 3))[0] == 1, "queue hello");
                var reply = WaitReply(runtime, 1, out _);
                var h = ParseReply(reply!, hello: true);
                Check(h.Status == AudioStatus.Ok && h.Value == 1 && h.CaptureFrames == 0, "guest capture request is masked to playback");
                Thread.Sleep(80);
                Check(host.Engine.CapturedFrames == 0, "capture endpoint was never opened by default");
            }
            finally { host.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
        }
        using (var runtime = new AudioRuntime(instance, new string('f', 31) + "2", enabled: true, capture: true))
        {
            var grant = AudioGrant.Parse(runtime.Present("attach").Base64);
            Check(grant.Capture, "capture opt-in travels in the grant");
            var host = AudioHost.Start(grant, BothCaps());
            try
            {
                Check(host.Caps == (AudioDeviceCaps.Playback | AudioDeviceCaps.Capture), "opt-in lease announces playback+capture");
                // No guest session is negotiated here: the engine stays idle and opens no device.
                for (int i = 0; i < 300 && !runtime.Status.Attached; i++) Thread.Sleep(10);
                Check(runtime.Status.Caps == (AudioDeviceCaps.Playback | AudioDeviceCaps.Capture), "status reports the opted-in caps");
                Check(host.Engine.CapturedFrames == 0, "opted-in engine still opens no device until a guest session exists");
            }
            finally { host.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
        }
    }

    // ---- 7. audio-configure switch and restrict-only ordering -----------------------------------
    static void ConfigureSwitch()
    {
        string instance = new string('c', 31) + "9";
        using var runtime = new AudioRuntime(instance, new string('d', 31) + "9", enabled: false);
        Check(runtime.Present("attach").Exit == 13, "disabled runtime refuses attach");
        runtime.Configure(true, false);
        var grant = AudioGrant.Parse(runtime.Present("attach").Base64);
        Check(!grant.Capture, "enabled without capture");
        Check(runtime.Present("attach").Exit == 16, "second attach is busy");
        Check(runtime.Present("detach:" + grant.Lease.ToString("N")).Exit == 0, "detach releases the lease");

        // restrictOnly cannot widen capture that was never allowed.
        runtime.Configure(true, true, restrictOnly: true);
        var grant2 = AudioGrant.Parse(runtime.Present("attach").Base64);
        Check(!grant2.Capture, "restrictOnly never widens capture");
        runtime.Present("detach:" + grant2.Lease.ToString("N"));

        // Disabling ends an active lease and refuses new ones.
        var grant3 = AudioGrant.Parse(runtime.Present("attach").Base64);
        runtime.Configure(false, false);
        Check(runtime.Present("attach").Exit == 13, "disabled again after an active lease");
        runtime.Present("detach:" + grant3.Lease.ToString("N"));

        // Explicit opt-in path (user turns the microphone on deliberately).
        runtime.Configure(true, true);
        var grant4 = AudioGrant.Parse(runtime.Present("attach").Base64);
        Check(grant4.Capture, "explicit capture opt-in is granted");
        runtime.Present("detach:" + grant4.Lease.ToString("N"));
        // Capture is implied off when the switch goes off, then back on without capture.
        runtime.Configure(false, true);
        Check(runtime.Present("attach").Exit == 13, "capture alone does not enable the switch");
        runtime.Configure(true, false);
        var grant5 = AudioGrant.Parse(runtime.Present("attach").Base64);
        Check(!grant5.Capture, "re-enabling without capture keeps playback only");
        runtime.Present("detach:" + grant5.Lease.ToString("N"));
    }

    // ---- 8. presenter protocol: user switch + present/release over the broker control pipe ------
    sealed class FakeControl : IAsyncDisposable
    {
        readonly AudioRuntime runtime;
        readonly string pipeName;
        readonly CancellationTokenSource stop = new();
        readonly Task task;
        public int Requests;

        public FakeControl(string instanceId, AudioRuntime runtime)
        {
            this.runtime = runtime;
            pipeName = "chrix-" + instanceId;
            task = Task.Run(ServeAsync);
        }

        async Task ServeAsync()
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await pipe.WaitForConnectionAsync(stop.Token).ConfigureAwait(false);
                    byte[] prefix = new byte[4];
                    await pipe.ReadExactlyAsync(prefix, stop.Token).ConfigureAwait(false);
                    int n = BinaryPrimitives.ReadInt32LittleEndian(prefix);
                    if (n is < 1 or > 262144) continue;
                    byte[] body = new byte[n];
                    await pipe.ReadExactlyAsync(body, stop.Token).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(body);
                    string op = doc.RootElement.GetProperty("Op").GetString() ?? "";
                    string path = doc.RootElement.TryGetProperty("Path", out var p) ? p.GetString() ?? "" : "";
                    Interlocked.Increment(ref Requests);
                    var (exit, b64) = Dispatch(op, path);
                    byte[] json = JsonSerializer.SerializeToUtf8Bytes(new { Exit = exit, Base64 = b64 });
                    byte[] outPrefix = new byte[4];
                    BinaryPrimitives.WriteInt32LittleEndian(outPrefix, json.Length);
                    await pipe.WriteAsync(outPrefix, stop.Token).ConfigureAwait(false);
                    await pipe.WriteAsync(json, stop.Token).ConfigureAwait(false);
                    await pipe.FlushAsync(stop.Token).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is OperationCanceledException or IOException) { }
        }

        (int, string) Dispatch(string op, string path)
        {
            switch (op)
            {
                case "audio-status":
                {
                    var s = runtime.Status;
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        attached = s.Attached, connected = s.Connected, available = s.Caps != AudioDeviceCaps.None,
                        caps = (uint)s.Caps, features = s.FeatureBits, rate = s.Rate, channels = s.Channels
                    });
                    return (0, Convert.ToBase64String(payload));
                }
                case "audio-configure":
                    if (path is not ("0:0" or "1:0" or "1:1")) return (22, "");
                    runtime.Configure(path[0] == '1', path[2] == '1');
                    return (0, "");
                case "audio-present":
                {
                    var r = runtime.Present(path);
                    return (r.Exit, r.Base64);
                }
                default:
                    return (22, "");
            }
        }

        public async ValueTask DisposeAsync()
        {
            await stop.CancelAsync().ConfigureAwait(false);
            try { await task.ConfigureAwait(false); } catch (Exception) { }
            stop.Dispose();
        }
    }

    static async Task PresenterProtocol()
    {
        string instance = new string('a', 31) + "7", run = new string('b', 31) + "7";
        var playbackProbe = PlaybackOnly(WasapiProbe.Probe());
        using var runtime = new AudioRuntime(instance, run, enabled: false);
        await using var control = new FakeControl(instance, runtime);
        var presenter = new AudioPresentationPresenter(() => playbackProbe);

        var off = await presenter.StatusAsync(instance);
        Check(!off.Attached && !off.Available, "status before any presenter");
        var on = await presenter.ConfigureAsync(instance, enabled: true, capture: false);
        Check(!on.Attached, "configured on, not yet presented");

        var attachment = await presenter.PresentAsync(instance);
        for (int i = 0; i < 300 && !runtime.Status.Attached; i++) Thread.Sleep(10);
        Check(runtime.Status.Attached, "presenter attach reached the runtime");
        Check(attachment.Host.Caps == AudioDeviceCaps.Playback, "presenter host announces playback only");
        var state = await presenter.StatusAsync(instance);
        Check(state.Attached && state.Available && state.Caps == (uint)AudioDeviceCaps.Playback, "status reports attached + available + caps");
        Check(state.FeatureBits == 0 && !state.Connected, "status before a guest handshake");

        Check(runtime.Dispatch(1, AudioResource.Open, [])[0] == 1, "guest opens stream");
        runtime.Dispatch(1, AudioResource.Frame, HelloFrame(features: 3));
        var reply = WaitReply(runtime, 1, out _);
        var hello = ParseReply(reply!, hello: true);
        Check(hello.Status == AudioStatus.Ok && hello.Value == 1, "playback-only negotiated through the presenter lease");

        await attachment.DisposeAsync();
        for (int i = 0; i < 300 && runtime.Status.Attached; i++) Thread.Sleep(10);
        Check(!runtime.Status.Attached, "dispose detaches the lease");
        Check(!attachment.Host.Lease.Valid, "host lease invalid after dispose");
        var after = await presenter.StatusAsync(instance);
        Check(!after.Attached, "status after release");

        await presenter.ConfigureAsync(instance, enabled: false);
        bool refused = false;
        try { await presenter.PresentAsync(instance); }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException) { refused = true; }
        Check(refused, "present refused while disabled");
        Check(control.Requests >= 5, $"broker control pipe handled {control.Requests} requests");
    }

    static int Main()
    {
        try
        {
            Console.WriteLine("[1/8] wire vectors");
            Vectors();
            Console.WriteLine("[2/8] lease/endpoint state machine");
            StateMachine();
            Console.WriteLine("[3/8] runtime + presentation pipe + host roundtrip");
            RuntimeRoundtrip();
            Console.WriteLine("[4/8] explicit unavailable path");
            Unavailable();
            Console.WriteLine("[5/8] direct WASAPI engine (no capture)");
            WasapiDirect();
            Console.WriteLine("[6/8] capture opt-in (microphone off by default)");
            CaptureOptIn();
            Console.WriteLine("[7/8] audio-configure switch and restrict-only");
            ConfigureSwitch();
            Console.WriteLine("[8/8] presenter protocol over the broker control pipe");
            PresenterProtocol().GetAwaiter().GetResult();
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            return 2;
        }
        Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
        return failures == 0 ? 0 : 1;
    }
}
