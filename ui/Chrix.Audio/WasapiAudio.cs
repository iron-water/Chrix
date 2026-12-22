// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Chrix.Audio;

/// <summary>Thrown when the host has no usable WASAPI endpoint or cannot open the requested
/// stream. Callers must surface this as <see cref="AudioStatus.Unavailable"/> or Stopped,
/// never pretend the stream works.</summary>
public sealed class AudioUnavailableException(string message) : Exception(message);

public sealed record AudioEndpointFormat(uint Rate, ushort Channels, ushort Bits, ushort Tag, bool Float)
{
    public override string ToString() => $"{Rate}Hz/{Channels}ch/{Bits}bit/{(Float ? "float" : Tag == 1 ? "pcm" : $"tag{Tag}")}";
}

public sealed record AudioProbeResult(AudioDeviceCaps Caps, string RenderId, string CaptureId,
    AudioEndpointFormat? RenderMix, AudioEndpointFormat? CaptureMix, string Reason)
{
    public bool Available => Caps != AudioDeviceCaps.None;
}

internal static class WasapiGuids
{
    internal static readonly Guid ClsidEnumerator = new("BCDE0395-E52F-467C-8E3D-C4579291692E");
    internal static readonly Guid IID_IAudioClient = new("1CB9AD4C-DBFA-4C32-B178-C2F568A703B2");
    internal static readonly Guid IID_IAudioRenderClient = new("F294ACFC-3146-4483-A7BF-ADDCA7C260E2");
    internal static readonly Guid IID_IAudioCaptureClient = new("C8ADBD64-E71E-48A0-A4DE-185C395CD317");
    internal const uint CLSCTX_ALL = 23;
    internal const uint Shared = 0;
    internal const uint FlagsAutoConvert = 0x80000000 | 0x08000000; // AUTOCONVERTPCM | SRC_DEFAULT_QUALITY
    internal const uint FlagsLoopback = 0x00020000;
    internal const uint BufferFlagsSilent = 0x2;
    internal const uint BufferFlagsDiscontinuity = 0x1;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct WaveFormatEx
{
    internal ushort FormatTag, Channels;
    internal uint SamplesPerSec, AvgBytesPerSec;
    internal ushort BlockAlign, BitsPerSample, ExtraSize;
}

[ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMMDeviceEnumerator
{
    void EnumAudioEndpoints(int dataFlow, uint stateMask, out IntPtr devices);
    void GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
    void GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id, out IMMDevice device);
    void RegisterEndpointNotificationCallback(IntPtr client);
    void UnregisterEndpointNotificationCallback(IntPtr client);
}

[ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMMDevice
{
    void Activate(ref Guid iid, uint clsCtx, IntPtr activationParams,
        [MarshalAs(UnmanagedType.IUnknown)] out object iface);
    void OpenPropertyStore(uint stgmAccess, out IntPtr properties);
    void GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
    void GetState(out uint state);
}

[ComImport, Guid("1CB9AD4C-DBFA-4C32-B178-C2F568A703B2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IAudioClient
{
    void Initialize(uint shareMode, uint streamFlags, long hnsBufferDuration, long hnsPeriodicity,
        IntPtr pFormat, ref Guid audioSessionGuid);
    void GetBufferSize(out uint numBufferFrames);
    void GetStreamLatency(out long latency);
    void GetCurrentPadding(out uint numPaddingFrames);
    void IsFormatSupported(uint shareMode, IntPtr pFormat, out IntPtr closestMatch);
    void GetMixFormat(out IntPtr ppDeviceFormat);
    void GetDevicePeriod(out long defaultPeriod, out long minPeriod);
    void Start();
    void Stop();
    void Reset();
    void SetEventHandle(IntPtr eventHandle);
    void GetService(ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);
}

[ComImport, Guid("F294ACFC-3146-4483-A7BF-ADDCA7C260E2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IAudioRenderClient
{
    void GetBuffer(uint numFramesRequested, out IntPtr data);
    void ReleaseBuffer(uint numFramesWritten, uint flags);
}

[ComImport, Guid("C8ADBD64-E71E-48A0-A4DE-185C395CD317"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IAudioCaptureClient
{
    void GetBuffer(out IntPtr data, out uint numFramesRead, out uint flags, out ulong devicePosition, out ulong qpcPosition);
    void ReleaseBuffer(uint numFramesRead);
    void GetNextPacketSize(out uint numFramesInNextPacket);
}

/// <summary>User-mode WASAPI discovery. Never installs drivers or host services.</summary>
public static class WasapiProbe
{
    public static AudioProbeResult Probe()
    {
        if (!OperatingSystem.IsWindows())
            return new(AudioDeviceCaps.None, "", "", null, null, "WASAPI requires Windows");
        var caps = AudioDeviceCaps.None;
        string renderId = "", captureId = "", reason = "";
        AudioEndpointFormat? renderMix = null, captureMix = null;
        try
        {
            var enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(WasapiGuids.ClsidEnumerator, throwOnError: true)!)!;
            if (TryDefault(enumerator, 0, out var renderDevice, out var renderFormat))
            {
                renderId = DeviceId(renderDevice!);
                renderMix = renderFormat;
                caps |= AudioDeviceCaps.Playback;
            }
            if (TryDefault(enumerator, 1, out var captureDevice, out var captureFormat))
            {
                captureId = DeviceId(captureDevice!);
                captureMix = captureFormat;
                caps |= AudioDeviceCaps.Capture;
            }
            if (caps == AudioDeviceCaps.None) reason = "no default WASAPI render or capture endpoint";
        }
        catch (Exception e)
        {
            reason = $"WASAPI endpoint enumeration failed: {e.GetType().Name} 0x{e.HResult:x8}";
        }
        return new(caps, renderId, captureId, renderMix, captureMix, reason);
    }

    static string DeviceId(IMMDevice device)
    {
        try { device.GetId(out string id); return id; }
        catch (COMException) { return ""; }
    }

    internal static bool TryDefault(IMMDeviceEnumerator enumerator, int flow, out IMMDevice? device, out AudioEndpointFormat? format)
    {
        device = null;
        format = null;
        try
        {
            enumerator.GetDefaultAudioEndpoint(flow, 0, out device);
            var client = ActivateClient(device);
            client.GetMixFormat(out IntPtr mix);
            try { format = ParseFormat(mix); }
            finally { Marshal.FreeCoTaskMem(mix); }
            return true;
        }
        catch (COMException)
        {
            return false;
        }
    }

    internal static IAudioClient ActivateClient(IMMDevice device)
    {
        Guid iid = WasapiGuids.IID_IAudioClient;
        device.Activate(ref iid, WasapiGuids.CLSCTX_ALL, 0, out object obj);
        return (IAudioClient)obj;
    }

    internal static AudioEndpointFormat ParseFormat(IntPtr ptr)
    {
        var wf = Marshal.PtrToStructure<WaveFormatEx>(ptr);
        bool isFloat = wf.FormatTag == 3;
        if (wf.FormatTag == 0xFFFE) // WAVE_FORMAT_EXTENSIBLE
        {
            // after the 18-byte WAVEFORMATEX: validBits u16, channelMask u32, SubFormat GUID
            ushort validBits = (ushort)Marshal.ReadInt16(ptr, 18);
            byte[] sub = new byte[16];
            Marshal.Copy(ptr + 24, sub, 0, 16);
            isFloat = sub[0] == 3 && sub[1] == 0 && sub[2] == 0 && sub[3] == 0;
            if (validBits != 0 && validBits < wf.BitsPerSample) { /* container bits stay authoritative for stride */ }
        }
        return new(wf.SamplesPerSec, wf.Channels, wf.BitsPerSample, wf.FormatTag, isFloat);
    }

    internal static IntPtr AllocateS16Format(uint rate, ushort channels)
    {
        var wf = new WaveFormatEx
        {
            FormatTag = 1, Channels = channels, SamplesPerSec = rate,
            BlockAlign = (ushort)(channels * 2), BitsPerSample = 16,
            AvgBytesPerSec = rate * channels * 2
        };
        IntPtr ptr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WaveFormatEx>());
        Marshal.StructureToPtr(wf, ptr, false);
        return ptr;
    }
}

/// <summary>PCM conversion used only when WASAPI refuses AUTOCONVERTPCM and the mix format
/// differs from the negotiated s16le stream. Same-rate only; a differing mix rate raises
/// <see cref="AudioUnavailableException"/> instead of silently resampling.</summary>
internal static class PcmConvert
{
    // kind: 16 = s16, 32 = s32, -32 = float32
    internal static int KindOf(AudioEndpointFormat format) =>
        format.Float ? -32 : format.Bits == 16 ? 16 : format.Bits == 32 ? 32 : throw new AudioUnavailableException("Unsupported mix sample width");

    internal static void S16ToDevice(ReadOnlySpan<byte> src, int frames, int srcChannels, Span<byte> dst, int dstChannels, int kind)
    {
        int dstBytes = frames * dstChannels * (kind == 16 ? 2 : 4);
        if (dst.Length < dstBytes) throw new AudioUnavailableException("Mix buffer too small");
        for (int f = 0; f < frames; f++)
            for (int c = 0; c < dstChannels; c++)
            {
                float sample = ChannelValue(src, f, srcChannels, c);
                int at = (f * dstChannels + c) * (kind == 16 ? 2 : 4);
                switch (kind)
                {
                    case 16: BinaryPrimitives.WriteInt16LittleEndian(dst[at..], (short)Math.Clamp((int)MathF.Round(sample * 32767f), -32768, 32767)); break;
                    case 32: BinaryPrimitives.WriteInt32LittleEndian(dst[at..], (int)Math.Clamp(MathF.Round(sample * 2147483647f), int.MinValue, int.MaxValue)); break;
                    default: BinaryPrimitives.WriteSingleLittleEndian(dst[at..], sample); break;
                }
            }
    }

    internal static void DeviceToS16(ReadOnlySpan<byte> src, int frames, int srcChannels, int kind, Span<byte> dst, int dstChannels)
    {
        int srcBytes = frames * srcChannels * (kind == 16 ? 2 : 4);
        if (src.Length < srcBytes) throw new AudioUnavailableException("Capture buffer too small");
        for (int f = 0; f < frames; f++)
            for (int c = 0; c < dstChannels; c++)
            {
                float sample = 0;
                int count = 0;
                for (int s = 0; s < srcChannels; s++)
                {
                    if (srcChannels > 1 && dstChannels > 1 && s != Math.Min(c, srcChannels - 1)) continue;
                    int at = (f * srcChannels + s) * (kind == 16 ? 2 : 4);
                    sample += kind switch
                    {
                        16 => BinaryPrimitives.ReadInt16LittleEndian(src[at..]) / 32768f,
                        32 => BinaryPrimitives.ReadInt32LittleEndian(src[at..]) / 2147483648f,
                        _ => BinaryPrimitives.ReadSingleLittleEndian(src[at..])
                    };
                    count++;
                }
                if (count > 1) sample /= count;
                short value = (short)Math.Clamp((int)MathF.Round(sample * 32767f), -32768, 32767);
                BinaryPrimitives.WriteInt16LittleEndian(dst[((f * dstChannels + c) * 2)..], value);
            }
    }

    static float ChannelValue(ReadOnlySpan<byte> src, int frame, int srcChannels, int dstChannel)
    {
        if (srcChannels == 1) return BinaryPrimitives.ReadInt16LittleEndian(src[(frame * 2)..]) / 32768f;
        if (dstChannel < srcChannels) return BinaryPrimitives.ReadInt16LittleEndian(src[((frame * srcChannels + dstChannel) * 2)..]) / 32768f;
        return 0f;
    }
}

internal sealed class RenderStream : IDisposable
{
    readonly IAudioClient client;
    readonly IAudioRenderClient render;
    readonly uint bufferFrames;
    readonly int channels;         // negotiated (guest) channels
    readonly int frameBytes;       // negotiated frame bytes (channels * 2)
    readonly bool autoConvert;
    readonly int mixChannels;
    readonly int mixKind;

    RenderStream(IAudioClient client, IAudioRenderClient render, uint bufferFrames, int channels, bool autoConvert,
        int mixChannels, int mixKind)
    {
        this.client = client;
        this.render = render;
        this.bufferFrames = bufferFrames;
        this.channels = channels;
        frameBytes = channels * 2;
        this.autoConvert = autoConvert;
        this.mixChannels = mixChannels;
        this.mixKind = mixKind;
    }

    internal static RenderStream Open(uint rate, int channels)
    {
        var enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(WasapiGuids.ClsidEnumerator, throwOnError: true)!)!;
        enumerator.GetDefaultAudioEndpoint(0, 0, out var device);
        // Preferred path: shared stream with the engine's own conversion, feeding s16le directly.
        var client = WasapiProbe.ActivateClient(device);
        IntPtr s16 = WasapiProbe.AllocateS16Format(rate, (ushort)channels);
        Guid none = Guid.Empty;
        try
        {
            try
            {
                client.Initialize(WasapiGuids.Shared, WasapiGuids.FlagsAutoConvert, 1_000_000, 0, s16, ref none);
                return Finish(client, channels, autoConvert: true, mixChannels: channels, mixKind: 16);
            }
            catch (COMException) { /* fall through to the mix format path */ }
            var second = WasapiProbe.ActivateClient(device);
            second.GetMixFormat(out IntPtr mixPtr);
            try
            {
                var mix = WasapiProbe.ParseFormat(mixPtr);
                if (mix.Rate != rate)
                    throw new AudioUnavailableException($"WASAPI refused format conversion ({rate}Hz requested, mix {mix})");
                int kind = PcmConvert.KindOf(mix);
                second.Initialize(WasapiGuids.Shared, 0, 1_000_000, 0, mixPtr, ref none);
                return Finish(second, channels, autoConvert: false, mixChannels: mix.Channels, mixKind: kind);
            }
            finally { Marshal.FreeCoTaskMem(mixPtr); }
        }
        finally { Marshal.FreeCoTaskMem(s16); }
    }

    static RenderStream Finish(IAudioClient client, int channels, bool autoConvert, int mixChannels, int mixKind)
    {
        client.GetBufferSize(out uint bufferFrames);
        Guid iid = WasapiGuids.IID_IAudioRenderClient;
        client.GetService(ref iid, out object svc);
        var render = (IAudioRenderClient)svc;
        client.Start();
        return new(client, render, bufferFrames, channels, autoConvert, mixChannels, mixKind);
    }

    internal int Pump(AudioLease lease)
    {
        client.GetCurrentPadding(out uint padding);
        uint free = bufferFrames - padding;
        if (free == 0) return 0;
        if (lease.Status.QueuedRenderFrames == 0) return 0;
        int inBytes = checked((int)free * frameBytes);
        byte[] pcm = ArrayPool<byte>.Shared.Rent(inBytes);
        try
        {
            int got = lease.TakeRender(pcm.AsSpan(0, inBytes));
            int frames = got / frameBytes;
            if (frames == 0) return 0;
            render.GetBuffer((uint)frames, out IntPtr data);
            try
            {
                if (autoConvert)
                {
                    int bytes = frames * frameBytes;
                    Marshal.Copy(pcm, 0, data, bytes);
                    return frames;
                }
                int mixFrame = mixChannels * (mixKind == 16 ? 2 : 4);
                byte[] converted = ArrayPool<byte>.Shared.Rent(frames * mixFrame);
                try
                {
                    PcmConvert.S16ToDevice(pcm.AsSpan(0, frames * frameBytes), frames, channels,
                        converted.AsSpan(0, frames * mixFrame), mixChannels, mixKind);
                    Marshal.Copy(converted, 0, data, frames * mixFrame);
                    return frames;
                }
                finally { ArrayPool<byte>.Shared.Return(converted); }
            }
            finally { render.ReleaseBuffer((uint)frames, 0); }
        }
        finally { ArrayPool<byte>.Shared.Return(pcm); }
    }

    public void Dispose()
    {
        try { client.Stop(); } catch (COMException) { }
        try { render.ReleaseBuffer(0, 0); } catch (COMException) { }
        Marshal.ReleaseComObject(render);
        Marshal.ReleaseComObject(client);
    }
}

internal sealed class CaptureStream : IDisposable
{
    readonly IAudioClient client;
    readonly IAudioCaptureClient capture;
    readonly int channels;
    readonly bool autoConvert;
    readonly int mixChannels;
    readonly int mixKind;

    CaptureStream(IAudioClient client, IAudioCaptureClient capture, int channels, bool autoConvert, int mixChannels, int mixKind)
    {
        this.client = client;
        this.capture = capture;
        this.channels = channels;
        this.autoConvert = autoConvert;
        this.mixChannels = mixChannels;
        this.mixKind = mixKind;
    }

    internal static CaptureStream Open(uint rate, int channels)
    {
        var enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(WasapiGuids.ClsidEnumerator, throwOnError: true)!)!;
        enumerator.GetDefaultAudioEndpoint(1, 0, out var device);
        var client = WasapiProbe.ActivateClient(device);
        IntPtr s16 = WasapiProbe.AllocateS16Format(rate, (ushort)channels);
        Guid none = Guid.Empty;
        try
        {
            try
            {
                client.Initialize(WasapiGuids.Shared, WasapiGuids.FlagsAutoConvert, 1_000_000, 0, s16, ref none);
                return Finish(client, channels, autoConvert: true, mixChannels: channels, mixKind: 16);
            }
            catch (COMException) { }
            var second = WasapiProbe.ActivateClient(device);
            second.GetMixFormat(out IntPtr mixPtr);
            try
            {
                var mix = WasapiProbe.ParseFormat(mixPtr);
                if (mix.Rate != rate)
                    throw new AudioUnavailableException($"WASAPI capture refused format conversion ({rate}Hz requested, mix {mix})");
                int kind = PcmConvert.KindOf(mix);
                second.Initialize(WasapiGuids.Shared, 0, 1_000_000, 0, mixPtr, ref none);
                return Finish(second, channels, autoConvert: false, mixChannels: mix.Channels, mixKind: kind);
            }
            finally { Marshal.FreeCoTaskMem(mixPtr); }
        }
        finally { Marshal.FreeCoTaskMem(s16); }
    }

    static CaptureStream Finish(IAudioClient client, int channels, bool autoConvert, int mixChannels, int mixKind)
    {
        Guid iid = WasapiGuids.IID_IAudioCaptureClient;
        client.GetService(ref iid, out object svc);
        var capture = (IAudioCaptureClient)svc;
        client.Start();
        return new(client, capture, channels, autoConvert, mixChannels, mixKind);
    }

    internal int Pump(AudioLease lease)
    {
        int total = 0;
        while (true)
        {
            capture.GetNextPacketSize(out uint packet);
            if (packet == 0) break;
            capture.GetBuffer(out IntPtr data, out uint frames, out uint flags, out _, out _);
            try
            {
                if (frames == 0) continue;
                bool silent = (flags & WasapiGuids.BufferFlagsSilent) != 0;
                if (autoConvert)
                {
                    byte[] pcm = ArrayPool<byte>.Shared.Rent(checked((int)frames * channels * 2));
                    try
                    {
                        if (silent) Array.Clear(pcm, 0, (int)frames * channels * 2);
                        else Marshal.Copy(data, pcm, 0, (int)frames * channels * 2);
                        if (lease.PushCapture(pcm.AsSpan(0, (int)frames * channels * 2))) total += (int)frames;
                    }
                    finally { ArrayPool<byte>.Shared.Return(pcm); }
                }
                else
                {
                    int mixFrame = mixChannels * (mixKind == 16 ? 2 : 4);
                    byte[] mix = ArrayPool<byte>.Shared.Rent(checked((int)frames * mixFrame));
                    byte[] pcm = ArrayPool<byte>.Shared.Rent(checked((int)frames * channels * 2));
                    try
                    {
                        if (silent) Array.Clear(mix, 0, (int)frames * mixFrame);
                        else Marshal.Copy(data, mix, 0, (int)frames * mixFrame);
                        PcmConvert.DeviceToS16(mix.AsSpan(0, (int)frames * mixFrame), (int)frames, mixChannels, mixKind,
                            pcm.AsSpan(0, (int)frames * channels * 2), channels);
                        if (lease.PushCapture(pcm.AsSpan(0, (int)frames * channels * 2))) total += (int)frames;
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(mix);
                        ArrayPool<byte>.Shared.Return(pcm);
                    }
                }
            }
            finally { capture.ReleaseBuffer(frames); }
        }
        return total;
    }

    public void Dispose()
    {
        try { client.Stop(); } catch (COMException) { }
        Marshal.ReleaseComObject(capture);
        Marshal.ReleaseComObject(client);
    }
}

/// <summary>Runs the host side of an attached <see cref="AudioLease"/>: pulls guest PCM into a
/// shared-mode WASAPI render stream and pushes WASAPI capture PCM back for the guest's poll.
/// Streams open only while a guest session is connected; the engine stops on lease revoke.</summary>
public sealed class WasapiAudioEngine : IDisposable
{
    readonly AudioLease lease;
    readonly int tickMs;
    Thread? thread;
    volatile bool stopping;
    int started;
    long renderedFrames, capturedFrames, pumps;
    Exception? failure;

    public WasapiAudioEngine(AudioLease lease, int tickMs = 10)
    {
        this.lease = lease;
        this.tickMs = Math.Clamp(tickMs, 1, 100);
    }

    public long RenderedFrames => Interlocked.Read(ref renderedFrames);
    public long CapturedFrames => Interlocked.Read(ref capturedFrames);
    public long Pumps => Interlocked.Read(ref pumps);
    public Exception? Failure => Volatile.Read(ref failure);
    public bool Running => thread is { IsAlive: true } && !stopping;

    public void Start()
    {
        if (Interlocked.Exchange(ref started, 1) != 0) return;
        thread = new Thread(Run) { IsBackground = true, Name = "chrix-wasapi" };
        thread.Start();
    }

    void Run()
    {
        RenderStream? render = null;
        CaptureStream? capture = null;
        try
        {
            while (!stopping)
            {
                if (!lease.Valid) break;
                var status = lease.Status;
                if (!status.Connected)
                {
                    Release(ref render, ref capture);
                    Thread.Sleep(tickMs * 2);
                    continue;
                }
                bool wantRender = (status.FeatureBits & (uint)AudioFeatures.Playback) != 0 && render == null;
                bool wantCapture = (status.FeatureBits & (uint)AudioFeatures.Capture) != 0 && capture == null;
                if (wantRender)
                {
                    render?.Dispose();
                    render = RenderStream.Open(status.Rate, status.Channels);
                }
                if (wantCapture)
                {
                    capture?.Dispose();
                    capture = CaptureStream.Open(status.Rate, status.Channels);
                }
                bool worked = false;
                if (render != null)
                {
                    int n = render.Pump(lease);
                    if (n > 0) { Interlocked.Add(ref renderedFrames, n); worked = true; }
                }
                if (capture != null)
                {
                    int n = capture.Pump(lease);
                    if (n > 0) { Interlocked.Add(ref capturedFrames, n); worked = true; }
                }
                Interlocked.Increment(ref pumps);
                if (!worked) Thread.Sleep(tickMs);
            }
        }
        catch (Exception e) when (e is AudioUnavailableException or COMException or InvalidOperationException or InvalidCastException)
        {
            Volatile.Write(ref failure, e);
            try { lease.Stop(AudioStatus.Stopped); } catch (Exception) { }
        }
        finally { Release(ref render, ref capture); }
    }

    static void Release(ref RenderStream? render, ref CaptureStream? capture)
    {
        render?.Dispose();
        capture?.Dispose();
        render = null;
        capture = null;
    }

    public void Dispose()
    {
        stopping = true;
        thread?.Join(2000);
    }
}
