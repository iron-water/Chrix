// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Chrix.Audio;
using Chrix.Sdk;

static class G7AudioFixture
{
    const string Guest = "/opt/chrix-g7-audio";
    const string GuestScript = Guest + "/guest-sync.sh";
    const int Block = 38400, Rate = 48000, Channels = 2;
    const long MaxArchiveBytes = 300L << 20;
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };

    static async Task<int> Main(string[] args)
    {
        if (args is ["--selftest"])
        {
            await Selftest();
            return 0;
        }
        if (args is not [var pipe, var backend, var sink, var payload, var script, var evidence, var pulseMode, var tracer] ||
            backend is not ("pulseaudio" or "pipewire-pulse") || sink is not ("test" or "wasapi" or "auto") ||
            pulseMode is not ("default" or "generic") || pulseMode == "generic" && backend != "pulseaudio")
        {
            Console.Error.WriteLine("usage: PIPE BACKEND test|wasapi|auto PAYLOAD GUEST_SCRIPT EVIDENCE_DIR default|generic TRACER_OR_DASH");
            return 2;
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        try
        {
            await Run(pipe, backend, sink, payload, script, evidence, pulseMode == "generic", tracer, deadline.Token);
            return 0;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e);
            return 1;
        }
    }

    static void Require(bool ok, string detail)
    {
        if (!ok) throw new InvalidOperationException(detail);
    }

    static async Task Run(string pipe, string backend, string sink, string payload, string script, string evidence,
        bool pulseGeneric, string tracer, CancellationToken ct)
    {
        Directory.CreateDirectory(evidence);
        string name = "g7-audio-" + Guid.NewGuid().ToString("N")[..8];
        await using var client = await MachineClient.ConnectAsync(pipe, ct);
        var probe = sink == "test" ? null : ProbeRenderOnly();
        bool real = sink == "wasapi" || sink == "auto" && probe!.Available;
        if (real) Require(probe!.Available, probe.Reason);
        var created = await client.CallAsync("machine.create", new { name, arch = "amd64", live = true, ramMiB = 512, cpus = 1 }, ct);
        string instance = created.GetProperty("instanceId").GetString()!;
        var bound = new { name, expectedId = instance };
        Task<JsonElement> Call(string method, object data, CancellationToken token) => client.CallAsync(method, data, token);
        var guest = new GuestClient(client, name, instance, ct);
        Console.WriteLine($"G7 audio machine {name} {instance} {backend} sink={(real ? "WASAPI" : "test")}");
        try
        {
            await Call("machine.start", bound, ct);
            await guest.Shell("test ! -e /run/chrix-safe-mode && test -x /usr/local/lib/chrix/chrix-audio && " +
                "grep -qw chrix.audio=1 /proc/cmdline && test $(cat /sys/class/net/lo/type) = 772 && test ! -e /sys/class/net/eth0 && " +
                "test ! -e /dev/snd && command -v setpriv && command -v python3 && mkdir -m 0700 " + Guest);
            string agent = await guest.Shell("sha256sum /usr/local/lib/chrix/agent");
            Require(agent.StartsWith("8f00cd6811b0f292f464499a34a2fff267b36a576b8f44fca08c55fe6d2221d5 ", StringComparison.Ordinal), "all-net EXA1 guest agent differs");
            string relay = await guest.Shell("sha256sum /usr/local/lib/chrix/chrix-audio");
            Require(relay.StartsWith("f05de7c9b9fe9d8d38302b68b6e2b94ade826dcf57fe43a91e5bf0d0698d6e9e ", StringComparison.Ordinal), "verified guest audio relay differs");
            await guest.Upload(script, GuestScript);
            if (tracer != "-")
            {
                await guest.Upload(tracer, Guest + "/trace-child.so");
                await guest.Shell($"chmod 0644 {Guest}/trace-child.so");
            }
            await guest.Upload(payload, Guest + "/payload.tar.gz");
            await guest.Shell($"chmod 0644 {GuestScript}; test -x /usr/local/lib/chrix/chrix-audio-init.sh; " +
                "grep -Fq 'relay.ready' /usr/local/lib/chrix/chrix-audio-init.sh");
            string checksum;
            using (var file = File.OpenRead(payload)) checksum = Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct));
            Console.WriteLine(await guest.Shell($"/bin/sh {GuestScript} prepare {backend} {Guest} {Guest}/payload.tar.gz {checksum}", 120000));
            await guest.Shell($"rm -f {Guest}/payload.tar.gz; install -o 1000 -g 1000 -m 0600 /dev/null {Guest}/server.log; " +
                $"install -o 1000 -g 1000 -m 0600 /dev/null {Guest}/relay.log");
            string appEnv = pulseGeneric ? "env PULSE_NO_SIMD=1 " : "";
            string serve = await guest.StartServer(AsGuestUser($"{appEnv}/bin/sh {GuestScript} serve {backend} {Guest}"), ct);
            Console.WriteLine(await guest.Shell(AsGuestUser($"/bin/sh {GuestScript} discover {backend} {Guest}"), 120000));

            var presenter = new AudioPresentationPresenter(() => probe ?? throw new InvalidOperationException("no device probe in test mode"));
            await presenter.ConfigureAsync(instance, enabled: true, capture: false, cancellation: ct);
            await guest.Shell($"printf '%s\\n' {backend} >{Guest}/relay.ready.tmp; chmod 0644 {Guest}/relay.ready.tmp; mv {Guest}/relay.ready.tmp {Guest}/relay.ready");
            // Always establish the actual nonzero application PCM through the
            // private test sink first. Idle silence alone cannot be the oracle.
            PlaybackReceipt checkedOutput;
            await using (var attachment = await TestAttachment.Start(instance, ct))
                checkedOutput = await Play(guest, backend, attachment.Lease, ct);
            PlaybackReceipt? realOutput = null;
            if (real)
            {
                await using var attachment = await TestAttachment.Start(instance, ct);
                realOutput = await PlaySilence(guest, backend, attachment.Lease, ct);
            }
            await presenter.ConfigureAsync(instance, enabled: false, capture: false, cancellation: ct);
            await guest.Shell($"rm -f {Guest}/relay.ready");
            await guest.StopServer(serve, ct);
            await File.WriteAllTextAsync(Path.Combine(evidence, "playback.json"), JsonSerializer.Serialize(new
                { name, instance, backend, pulseGeneric, payloadSha256 = checksum, agent = agent.Trim(), relay = relay.Trim(),
                  testSink = checkedOutput, wasapi = realOutput }, Json), ct);
            Console.WriteLine($"PASS guest {backend} playback through real AF_VSOCK 4046/op28, witness {checkedOutput.WitnessFrames} frames");
            if (realOutput != null) Console.WriteLine($"PASS WASAPI drained {realOutput.Frames} silent frames at {realOutput.Rate} Hz");
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            await guest.Collect(evidence, cleanup.Token);
            try { await Call("machine.stop", bound, cleanup.Token); }
            finally { await Call("machine.delete", bound, cleanup.Token); }
        }
    }

    static string AsGuestUser(string command) => "/usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups " + command;

    static async Task<PlaybackReceipt> Play(GuestClient guest, string backend, AudioLease lease, CancellationToken ct)
    {
        // The guest's existing supervisor starts the unchanged static relay
        // through the fixture bootstrap, using only the private null monitor.
        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bounded.CancelAfter(TimeSpan.FromSeconds(85));
        CancellationToken token = bounded.Token;
        while (!lease.Status.Connected)
        {
            await Task.Delay(40, token);
        }
        var negotiated = lease.Status;
        Require(negotiated is { FeatureBits: (uint)AudioFeatures.Playback, Rate: Rate, Channels: Channels, QueuedCaptureFrames: 0 },
            "unexpected audio direction or format");
        string graph = await guest.Shell(AsGuestUser($"/bin/sh {GuestScript} playback-ready {backend} {Guest}"), 45000, token);
        Console.WriteLine(graph);
        long silentBaseline = 0;
        byte[] scratch = new byte[Block];
        while (silentBaseline < 4800)
        {
            int count = lease.TakeRender(scratch);
            Require(scratch.AsSpan(0, count).IndexOfAnyExcept((byte)0) < 0, "unexpected guest audio before private playback");
            silentBaseline += count / 4;
            await Task.Delay(12, token);
        }
        var capture = new TestSink();
        var play = guest.Shell(AsGuestUser($"env G7_PCM_PATTERN=witness /bin/sh {GuestScript} play {backend} {Guest}"), 20000, token);
        while (!play.IsCompleted || capture.WitnessFrames < 480 || capture.Positive < 32 || capture.Negative < 32)
        {
            if (play.IsFaulted || play.IsCanceled) await play;
            capture.Accept(scratch.AsSpan(0, lease.TakeRender(scratch)));
            Require(capture.Frames <= 45 * Rate, "test PCM exceeded the fixture window");
            await Task.Delay(12, token);
        }
        Console.WriteLine(await play);
        capture.Check();
        return new("test-sink", capture.Frames, capture.WitnessFrames, silentBaseline, negotiated.Rate, negotiated.Channels, negotiated.FeatureBits);
    }

    static async Task<PlaybackReceipt> PlaySilence(GuestClient guest, string backend, AudioLease guestLease, CancellationToken cancellation)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        limit.CancelAfter(TimeSpan.FromSeconds(45));
        var ct = limit.Token;
        while (!guestLease.Status.Connected) await Task.Delay(40, ct);
        var state = guestLease.Status;
        Require(state is { FeatureBits: 1, Rate: Rate, Channels: Channels, QueuedCaptureFrames: 0 }, "bad silent render negotiation");
        Console.WriteLine(await guest.Shell(AsGuestUser($"/bin/sh {GuestScript} playback-ready {backend} {Guest}"), 15000, ct));
        // First collect exactly 200 ms of verified zero guest PCM into a finite
        // buffer. The physical endpoint cannot receive any late test witness.
        byte[] silence = new byte[Block];
        int copied = 0;
        byte[] bytes = new byte[Block];
        var playback = guest.Shell(AsGuestUser($"env G7_PCM_PATTERN=silence /bin/sh {GuestScript} play {backend} {Guest}"), 20000, ct);
        while (!playback.IsCompleted || copied < silence.Length)
        {
            if (playback.IsFaulted || playback.IsCanceled) await playback;
            int length = guestLease.TakeRender(bytes);
            Require(bytes.AsSpan(0,length).IndexOfAnyExcept((byte)0) < 0, "non-silent guest bytes in the real-output phase");
            int count = Math.Min(length, silence.Length - copied);
            bytes.AsSpan(0,count).CopyTo(silence.AsSpan(copied));
            copied += count;
            await Task.Delay(10, ct);
        }
        Console.WriteLine(await playback);
        using var renderLimit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        renderLimit.CancelAfter(TimeSpan.FromSeconds(3));
        var (mix, submitted) = await Task.Run(() => RenderVerifiedSilence(silence, renderLimit.Token), renderLimit.Token);
        return new("wasapi-silent-drained", submitted, 0, 0, mix.Rate, mix.Channels, state.FeatureBits);
    }

    static (AudioEndpointFormat Mix, uint Frames) RenderVerifiedSilence(ReadOnlySpan<byte> pcm, CancellationToken ct)
    {
        Require(pcm.Length == Block && pcm.IndexOfAnyExcept((byte)0) < 0, "WASAPI accepts only 200ms of verified guest silence");
        // Keep the shared render stream on one thread. Submit silence in the
        // device mix format and pair each packet's GetBuffer and ReleaseBuffer.
        var enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(WasapiGuids.ClsidEnumerator, throwOnError: true)!)!;
        enumerator.GetDefaultAudioEndpoint(0, 0, out var device);
        var client = WasapiProbe.ActivateClient(device);
        client.GetMixFormat(out IntPtr format);
        AudioEndpointFormat mix;
        try
        {
            mix = WasapiProbe.ParseFormat(format);
            Guid session = Guid.Empty;
            client.Initialize(WasapiGuids.Shared, 0, 1_000_000, 0, format, ref session);
        }
        finally { Marshal.FreeCoTaskMem(format); }
        client.GetBufferSize(out uint capacity);
        uint target = mix.Rate / 5;
        Require(target > 0 && capacity > 0, "WASAPI returned an empty render format or buffer");
        Guid iid = WasapiGuids.IID_IAudioRenderClient;
        client.GetService(ref iid, out object service);
        var render = (IAudioRenderClient)service;
        uint submitted = 0;
        ct.ThrowIfCancellationRequested();
        client.Start();
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                client.GetCurrentPadding(out uint padding);
                if (submitted == target && padding == 0) break;
                Require(padding <= capacity, "invalid WASAPI render buffer padding");
                uint batch = Math.Min(capacity - padding, target - submitted);
                if (batch > 0)
                {
                    render.GetBuffer(batch, out _);
                    render.ReleaseBuffer(batch, WasapiGuids.BufferFlagsSilent);
                    submitted += batch;
                }
                Thread.Sleep(5);
            }
        }
        finally { client.Stop(); }
        return (mix, submitted);
    }

    sealed record PlaybackReceipt(string Kind, long Frames, long WitnessFrames, long BaselineSilentFrames, uint Rate, int Channels, uint Features);

    sealed class TestSink
    {
        public long Frames { get; private set; }
        public long Positive { get; private set; }
        public long Negative { get; private set; }
        public long WitnessFrames => Positive + Negative;
        public void Accept(ReadOnlySpan<byte> pcm)
        {
            Require(pcm.Length % 4 == 0, "test sink received a partial stereo frame");
            for (int offset = 0; offset < pcm.Length; offset += 4)
            {
                int left = BinaryPrimitives.ReadInt16LittleEndian(pcm[offset..]);
                int right = BinaryPrimitives.ReadInt16LittleEndian(pcm[(offset + 2)..]);
                Require(Math.Abs(left) <= 32 && Math.Abs(right) <= 32, "test sink received samples outside the witness envelope");
                if (left >= 8 && right <= -8) Positive++;
                if (left <= -8 && right >= 8) Negative++;
            }
            Frames += pcm.Length / 4;
        }
        public void Check() => Require(WitnessFrames >= 480 && Positive >= 32 && Negative >= 32, "test sink did not witness both polarities of the guest application PCM");
    }

    static async Task Selftest()
    {
        var sink = new TestSink();
        sink.Accept(new byte[38400]);
        try { sink.Check(); throw new ApplicationException("silence bypassed the witness oracle"); }
        catch (InvalidOperationException) { }
        byte[] marker = new byte[9600 * 4];
        for (int i = 0; i < 9600; ++i)
        {
            short value = (short)((i / 32 & 1) == 0 ? 16 : -16);
            BinaryPrimitives.WriteInt16LittleEndian(marker.AsSpan(i * 4), value);
            BinaryPrimitives.WriteInt16LittleEndian(marker.AsSpan(i * 4 + 2), (short)-value);
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var resource = Guid.NewGuid();
        using var endpoint = new AudioEndpoint(new string('1',32),new string('2',32),resource);
        using var lease = endpoint.Attach(AudioDeviceCaps.Playback);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        string name = "g7-audio-selftest-" + Guid.NewGuid().ToString("N");
        var server = AudioPresentationServer.ServeAsync(endpoint, resource, name, stop.Token);
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await client.ConnectAsync(3000, deadline.Token);
            async Task<byte[]> Request(AudioResourceCommand command, byte[] body)
            {
                await AudioPresentationChannel.WriteAsync(client, AudioPresentationChannel.Encode(1, (uint)command, body), deadline.Token);
                return await AudioPresentationChannel.ReadAsync(client, 262144, deadline.Token);
            }
            Require((await Request(AudioResourceCommand.Open, []))[0] == 1, "test resource did not open");
            byte[] hello = new byte[40];
            Header(hello, 1, 1, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(hello.AsSpan(24), Rate);
            BinaryPrimitives.WriteUInt16LittleEndian(hello.AsSpan(28), 2);
            BinaryPrimitives.WriteUInt16LittleEndian(hello.AsSpan(30), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(hello.AsSpan(32), (uint)AudioFeatures.Playback);
            BinaryPrimitives.WriteUInt32LittleEndian(hello.AsSpan(36), 480);
            var reply = await Request(AudioResourceCommand.Frame, hello);
            Require(reply.Length > 1 && reply[0] == AudioResource.Keep && WireReply.TryParse(reply.AsSpan(1), out _) &&
                BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(25)) == 0, "test resource did not negotiate playback");
            ulong epoch = BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(17));
            Require(epoch != 0 && lease.Status is { FeatureBits: 1, Rate: Rate, Channels: 2 }, "bad test lease negotiation");
            byte[] frame = new byte[24 + 1920];
            byte[] pcm = new byte[1920];
            for (int offset = 0; offset < marker.Length; offset += pcm.Length)
            {
                Header(frame, 2, (uint)(2 + offset / pcm.Length), epoch);
                marker.AsSpan(offset, pcm.Length).CopyTo(frame.AsSpan(24));
                reply = await Request(AudioResourceCommand.Frame, frame);
                Require(reply.Length > 1 && reply[0] == AudioResource.Keep && WireReply.TryParse(reply.AsSpan(1), out var play) &&
                    play.Status == AudioStatus.Ok && play.Epoch == epoch, "test resource rejected PCM");
                Require(lease.TakeRender(pcm) == pcm.Length, "test lease dropped PCM");
                sink.Accept(pcm);
            }
            sink.Check();
            Require(sink.WitnessFrames == 9600 && sink.Positive == 4800 && sink.Negative == 4800, "unexpected PCM oracle counters");
            Console.WriteLine("PASS production presentation pipe and playback-only endpoint; test sink rejects idle PCM and accounts 9600 stereo witness frames");
        }
        finally { await stop.CancelAsync(); await server; }
    }

    static void Header(Span<byte> frame, ushort kind, uint sequence, ulong epoch)
    {
        "AUD1"u8.CopyTo(frame);
        BinaryPrimitives.WriteUInt16LittleEndian(frame[4..], 1);
        BinaryPrimitives.WriteUInt16LittleEndian(frame[6..], kind);
        BinaryPrimitives.WriteUInt32LittleEndian(frame[8..], sequence);
        BinaryPrimitives.WriteUInt64LittleEndian(frame[16..], epoch);
    }

    static AudioProbeResult ProbeRenderOnly()
    {
        if (!OperatingSystem.IsWindows()) return new(AudioDeviceCaps.None, "", "", null, null, "WASAPI requires Windows");
        try
        {
            var en = (IMMDeviceEnumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(WasapiGuids.ClsidEnumerator, throwOnError: true)!)!;
            // eRender / eConsole only. Never discover nor activate eCapture.
            if (WasapiProbe.TryDefault(en, 0, out var device, out var format))
            {
                device!.GetId(out string id);
                return new(AudioDeviceCaps.Playback, id, "", format, null, "");
            }
            return new(AudioDeviceCaps.None, "", "", null, null, "no default WASAPI render endpoint");
        }
        catch (COMException e)
        {
            return new(AudioDeviceCaps.None, "", "", null, null, $"WASAPI render probe 0x{e.HResult:x8}");
        }
    }

    sealed class TestAttachment : IAsyncDisposable
    {
        readonly AudioGrant grant;
        readonly AudioEndpoint endpoint;
        readonly CancellationTokenSource stop = new();
        readonly Task server;
        public AudioLease Lease { get; }
        TestAttachment(AudioGrant grant)
        {
            Require(!grant.Capture, "refusing a grant with capture enabled");
            this.grant = grant;
            endpoint = new(grant.InstanceId, grant.RunId, grant.ResourceSession, grant.LeaseGeneration);
            Lease = endpoint.Attach(AudioDeviceCaps.Playback);
            server = AudioPresentationServer.ServeAsync(endpoint, grant.ResourceSession, grant.PipeName, stop.Token);
        }
        public static async Task<TestAttachment> Start(string instance, CancellationToken ct)
        {
            Reply reply = await Broker(instance, "attach", ct);
            Require(reply.Exit == 0 && !string.IsNullOrEmpty(reply.Base64), $"audio attach refused: {reply.Exit}");
            AudioGrant grant = AudioGrant.Parse(reply.Base64);
            Require(grant.InstanceId == instance, "audio grant identity mismatch");
            try { return new(grant); }
            catch { await Broker(instance, "detach:" + grant.Lease.ToString("N"), CancellationToken.None); throw; }
        }
        public async ValueTask DisposeAsync()
        {
            Lease.Dispose();
            await stop.CancelAsync();
            try { await server; }
            finally
            {
                endpoint.Dispose();
                stop.Dispose();
                await Broker(grant.InstanceId, "detach:" + grant.Lease.ToString("N"), CancellationToken.None);
            }
        }
        static async Task<Reply> Broker(string instance, string path, CancellationToken ct)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            using var pipe = new NamedPipeClientStream(".", "chrix-" + instance, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.ConnectAsync(3000, timeout.Token);
            await AudioPresentationChannel.WriteAsync(pipe, JsonSerializer.SerializeToUtf8Bytes(new { Op = "audio-present", Path = path }), timeout.Token);
            byte[] data = await AudioPresentationChannel.ReadAsync(pipe, 262144, timeout.Token);
            return JsonSerializer.Deserialize<Reply>(data, Json) ?? throw new IOException("empty broker reply");
        }
        sealed record Reply(int Exit, string Base64);
    }

    sealed class GuestClient(MachineClient client, string name, string instance, CancellationToken cancellation)
    {
        public async Task<string> Shell(string command, int timeoutMs = 15000, CancellationToken? overrideToken = null)
        {
            var ct = overrideToken ?? cancellation;
            var (outId, output) = await client.OpenStreamAsync("download", ct);
            var (errId, error) = await client.OpenStreamAsync("download", ct);
            using (output)
            using (error)
            using (var stdout = new StreamReader(output))
            using (var stderr = new StreamReader(error))
            {
                Task<string> readOutput = stdout.ReadToEndAsync(ct);
                Task<string> readError = stderr.ReadToEndAsync(ct);
                var result = await client.CallAsync("exec.run", new { name, expectedId = instance,
                    argv = new[] { "/bin/sh", "-ec", command }, stdout = outId, stderr = errId, timeoutMs }, ct);
                string text = await readOutput;
                string diagnostic = await readError;
                Require(result.GetProperty("exit").GetInt32() == 0, $"guest shell failed ({result.GetRawText()}) {diagnostic}\n{text}");
                return text.TrimEnd();
            }
        }
        public async Task Upload(string source, string destination)
        {
            using var input = File.OpenRead(source);
            Require(input.Length is > 0 and <= MaxArchiveBytes, "fixture input is outside the bounded upload size");
            var (streamId, stream) = await client.OpenStreamAsync("upload", cancellation);
            var call = client.CallAsync("fs.write", new { name, expectedId = instance, path = destination, streamId, expectedBytes = input.Length }, cancellation);
            await using (stream) await input.CopyToAsync(stream, cancellation);
            Require((await call).GetProperty("bytesWritten").GetInt64() == input.Length, "guest audio upload incomplete");
        }
        public async Task<string> StartServer(string command, CancellationToken ct)
        {
            string server = $"exec >{Guest}/server.log 2>&1; ulimit -c 0; {command}; " +
                $"code=$?; printf '%s\\n' \"$code\" >{Guest}/run/server.exit.tmp; " +
                $"mv {Guest}/run/server.exit.tmp {Guest}/run/server.exit; exit \"$code\"";
            var result = await client.CallAsync("exec.spawn", new { name, expectedId = instance,
                argv = new[] { "/bin/sh", "-c", server }, timeoutMs = 240000 }, ct);
            return result.GetProperty("executionId").GetString() ?? throw new IOException("missing guest server execution id");
        }
        public async Task StopServer(string execution, CancellationToken ct)
        {
            await client.CallAsync("exec.cancel", new { name, expectedId = instance, executionId = execution }, ct);
            await client.CallAsync("exec.wait", new { name, expectedId = instance, executionId = execution, timeoutMs = 10000 }, ct);
        }
        public async Task Collect(string evidence, CancellationToken ct)
        {
            try
            {
                string log = await Shell($"ls -ld {Guest}/run {Guest}/run/pulse {Guest}/run/pulse/native 2>&1 || true; " +
                    "dmesg 2>/dev/null | grep -E 'segfault|invalid opcode|general protection' | tail -n 12; " +
                    $"for f in server.log run/server.exit run/pipewire.log run/pipewire-pulse.log run/wireplumber.log run/sinks run/sources run/pactl-error.log relay.log; do " +
                    $"if [ -f {Guest}/$f ]; then printf '\\n[%s]\\n' \"$f\"; tail -c 4096 {Guest}/$f; fi; done", 9000, ct);
                await File.WriteAllTextAsync(Path.Combine(evidence, "guest.log"), log, ct);
            }
            catch (Exception e) when (e is IOException or ChrixRpcException or OperationCanceledException or InvalidOperationException)
            { Console.Error.WriteLine("guest cleanup/readback: " + e.Message); }
        }
    }
}
