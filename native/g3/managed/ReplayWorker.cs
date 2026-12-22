// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Chrix.Devices;

// This exception must escape device handlers. Resource denial remains a normal guest I/O error.
internal sealed class ReplayAbortException(string message, Exception? inner = null) : Exception(message, inner);

// All calls run on the original managed vCPU stack at existing CPU or MMIO rendezvous.
internal sealed class ReplayWorker : IDisposable
{
    const string Shim = "chrix-device-shim";
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_replay_enable(uint mode, ulong epoch);
    [DllImport(Shim, ExactSpelling = true)] static extern ulong g3_replay_now();
    [DllImport(Shim, ExactSpelling = true)] static extern ulong g3_replay_slice(ulong budget);
    [DllImport(Shim, ExactSpelling = true)] static extern ulong g3_replay_advance(ulong retired);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_replay_supply_entropy(byte[] bytes, uint size);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_replay_stack_ranges([Out] ulong[] ranges, uint capacity);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_replay_console_digest([Out] byte[] digest, uint length);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_replay_leave();

    readonly ResourceClient client;
    readonly IncrementalHash execution = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    readonly IncrementalHash console = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    // The fixed AMD64 register bank and XCR0/YMM_Hi128 contain guest CPU state. The
    // adjacent packet metadata includes host addresses and stays outside this digest.
    readonly byte[] registerBank = new byte[800 + 8 + 256];
    readonly byte mode;
    ulong boundaries, retired, lastRip;
    bool sealedTrace;

    internal ReplayWorker(ResourceClient client)
    {
        this.client = client;
        byte[] open = PrivateCall(ReplayWire.Open, [ReplayWire.Version]);
        if (open.Length != 10 || open[0] != ReplayWire.Version || open[1] is not (ReplayWire.Record or ReplayWire.Play))
            throw new ReplayAbortException("invalid replay activation");
        mode = open[1];
        if (g3_replay_enable(mode, BinaryPrimitives.ReadUInt64LittleEndian(open.AsSpan(2))) != 1)
            throw new ReplayAbortException("the native runtime rejected replay activation");
    }

    internal bool Playing => mode == ReplayWire.Play;
    internal ulong Now => g3_replay_now();
    ReplayPosition Position => new(boundaries, retired, Now);
    internal ulong Slice(ulong budget) => g3_replay_slice(budget);

    byte[] PrivateCall(ushort operation, ReadOnlySpan<byte> request)
    {
        try { return client.CallSpanBody(operation, request); }
        catch (IOException error) { throw new ReplayAbortException($"replay transport stopped at boundary {boundaries}, retired {retired}", error); }
    }

    void Stamp(ulong kind, ulong a, ulong b, ulong c, ulong d, ulong e)
    {
        if (sealedTrace) return;
        Span<byte> stamp = stackalloc byte[ReplayWire.PositionBytes + 6 * sizeof(ulong)];
        ReplayWire.WritePosition(stamp, Position);
        var fields = stamp[ReplayWire.PositionBytes..];
        BinaryPrimitives.WriteUInt64LittleEndian(fields, kind);
        BinaryPrimitives.WriteUInt64LittleEndian(fields[8..], a);
        BinaryPrimitives.WriteUInt64LittleEndian(fields[16..], b);
        BinaryPrimitives.WriteUInt64LittleEndian(fields[24..], c);
        BinaryPrimitives.WriteUInt64LittleEndian(fields[32..], d);
        BinaryPrimitives.WriteUInt64LittleEndian(fields[40..], e);
        execution.AppendData(stamp);
    }

    internal bool EnterCpu(nint packet, RamWindow window, Dma dma, Virtio?[] devices)
    {
        if (sealedTrace) return true;
        if (Marshal.ReadInt32(packet, 4) != CpuAbi.PacketBytes)
            throw new ReplayAbortException("replay requires the complete AMD64 register packet");
        var regs = packet + CpuAbi.Registers;
        lastRip = (ulong)Marshal.ReadInt64(regs, 256);
        boundaries++;
        Stamp(1, (ulong)Marshal.ReadInt64(packet, CpuAbi.Pgd), (ulong)Marshal.ReadInt64(packet, CpuAbi.Serial),
            (ulong)Marshal.ReadInt64(packet, CpuAbi.Count), (ulong)Marshal.ReadInt64(packet, CpuAbi.Pending), lastRip);
        Marshal.Copy(regs, registerBank, 0, registerBank.Length);
        execution.AppendData(registerBank);
        return Checkpoint(window, dma, devices);
    }

    internal void LeaveCpu(ulong steps, uint trap, uint access, ulong address, ulong instruction)
    {
        retired = checked(retired + steps);
        if (g3_replay_advance(steps) == 0) throw new ReplayAbortException("invalid replay instruction clock advance");
        Stamp(2, steps, trap, access, address, instruction);
    }

    internal bool EnterIo(uint slot, uint offset, uint width, uint write, uint value,
        RamWindow window, Dma dma, Virtio?[] devices)
    {
        if (sealedTrace) return true;
        boundaries++;
        Stamp(3, slot, offset, width, write, value);
        return Checkpoint(window, dma, devices);
    }

    internal void LeaveIo(uint result, uint irqs) => Stamp(4, result, irqs, 0, 0, 0);

    internal void ConsoleWrite(byte[] bytes)
    {
        if (sealedTrace) return;
        console.AppendData(bytes);
        execution.AppendData(bytes);
    }

    bool Checkpoint(RamWindow window, Dma dma, Virtio?[] devices)
    {
        if (boundaries != 1 && boundaries % ReplayWire.CheckEvery != 0) return true;
        Span<byte> point = stackalloc byte[ReplayWire.PointBytes];
        ReplayWire.WritePosition(point, Position);
        BinaryPrimitives.WriteUInt64LittleEndian(point[ReplayWire.PositionBytes..], lastRip);
        execution.GetHashAndReset(point[(ReplayWire.PositionBytes + 8)..]);
        byte[] response = PrivateCall(ReplayWire.Point, point);
        if (response is [0]) return true;
        if (response is not [1]) throw new ReplayAbortException("invalid replay checkpoint response");

        Span<byte> seal = stackalloc byte[ReplayWire.SealBytes];
        ReplayWire.WritePosition(seal, Position);
        ReadRam(window, dma, seal.Slice(ReplayWire.RamDigestOffset, ReplayWire.HashBytes));
        ReadDevices(devices, seal.Slice(ReplayWire.DeviceDigestOffset, ReplayWire.HashBytes));
        var nativeConsole = new byte[ReplayWire.HashBytes];
        if (g3_replay_console_digest(nativeConsole, (uint)nativeConsole.Length) != 1)
            throw new ReplayAbortException("cannot seal native console output");
        Span<byte> outputs = stackalloc byte[2 * ReplayWire.HashBytes];
        nativeConsole.CopyTo(outputs);
        console.GetHashAndReset(outputs[ReplayWire.HashBytes..]);
        SHA256.HashData(outputs, seal[ReplayWire.ConsoleDigestOffset..]);
        if (PrivateCall(ReplayWire.Seal, seal).Length != 0)
            throw new ReplayAbortException("invalid replay seal response");
        sealedTrace = true;
        if (g3_replay_leave() != 1) throw new ReplayAbortException("cannot leave the parked replay vCPU");
        return !Playing;
    }

    static void ReadRam(RamWindow window, Dma dma, Span<byte> digest)
    {
        var ranges = new ulong[4 * ReplayWire.MaxStacks];
        int countStacks = g3_replay_stack_ranges(ranges, ReplayWire.MaxStacks);
        if (countStacks is <= 0 or > ReplayWire.MaxStacks) throw new ReplayAbortException("cannot read native Fiber bounds");
        using var hash = new ReplayMemoryDigest(ranges.AsSpan(0, 4 * countStacks));
        byte[] buffer = ArrayPool<byte>.Shared.Rent(1 << 20);
        try
        {
            for (ulong offset = window.First; offset < window.End;)
            {
                int count = (int)Math.Min((ulong)buffer.Length, window.End - offset);
                dma.Copy(offset, buffer, 0, count, false);
                hash.Append(offset, buffer.AsSpan(0, count));
                offset += (uint)count;
            }
            hash.Finish(digest);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    static void ReadDevices(Virtio?[] devices, Span<byte> digest)
    {
        using var stream = new MemoryStream();
        using var words = new BinaryWriter(stream);
        for (int i = 0; i < devices.Length; ++i)
        {
            if (devices[i] is not { } device) continue;
            var state = new HotDeviceState();
            device.ExportHotQueueState(state);
            words.Write(i);
            foreach (uint field in new[] { state.DeviceId, state.Status, state.Irq, state.Fs,
                state.Ds, state.Sel, state.Low, state.High, device.Generation, (uint)state.Rings.Count }) words.Write(field);
            if (device is ConsoleDevice console) { words.Write(console.Cols); words.Write(console.Rows); }
            if (device is VsockDevice socket) socket.WriteReplayState(words);
            foreach (var ring in state.Rings)
            {
                words.Write(ring.Index); words.Write(ring.Ready); words.Write(ring.N); words.Write(ring.Next);
                words.Write(ring.Used); words.Write(ring.Desc); words.Write(ring.Avail); words.Write(ring.Done);
            }
        }
        words.Flush();
        SHA256.HashData(stream.GetBuffer().AsSpan(0, (int)stream.Length), digest);
    }

    internal void SupplyEntropy(uint length)
    {
        byte[] entropy = Exchange(ReplayWire.Entropy, size: length);
        try
        {
            if (entropy.Length != length || g3_replay_supply_entropy(entropy, length) != 1)
                throw new ReplayAbortException("kernel entropy rendezvous failed");
        }
        finally { CryptographicOperations.ZeroMemory(entropy); }
    }

    internal byte[] Exchange(ushort op, ulong offset = 0, uint size = 0, ReadOnlySpan<byte> input = default)
    {
        if (input.Length > ReplayWire.MaxData || size > ReplayWire.MaxData) throw new IOException("replay resource limit");
        byte[] request = new byte[ReplayWire.InputHeader + input.Length];
        ReplayWire.WritePosition(request, Position);
        ReplayWire.WriteKey(request.AsSpan(ReplayWire.PositionBytes), op, size, offset);
        input.CopyTo(request.AsSpan(ReplayWire.InputHeader));
        byte[] response = PrivateCall(ReplayWire.Input, request);
        if (ReplayWire.Denied(response)) throw new IOException("recorded resource denial");
        if (response.Length == 0 || response[0] != 0) throw new ReplayAbortException("invalid replay resource response");
        return response[1..];
    }

    public void Dispose()
    {
        execution.Dispose();
        console.Dispose();
    }
}

internal sealed class ReplayBlock(ReplayWorker replay, bool readOnly, long length) : IBlock
{
    public long Length => length;
    public bool ReadOnly => readOnly;
    public void Read(long offset, Span<byte> data)
    {
        byte[] response = replay.Exchange(readOnly ? (ushort)2 : (ushort)3, (ulong)offset, (uint)data.Length);
        if (response.Length != data.Length) throw new IOException("short recorded sector read");
        response.CopyTo(data);
    }
    public void Write(long offset, ReadOnlySpan<byte> data) => _ = replay.Exchange(4, (ulong)offset, (uint)data.Length, data);
    public void Flush() => _ = replay.Exchange(5);
    public void Dispose() { }
}
