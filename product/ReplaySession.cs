// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.Devices;

namespace Chrix.Product;

// The per-machine broker owns the recording lease and file. The resource pipe
// supplies inputs at the vCPU's current boundary. Only the host control pipe can
// ask the broker to seal or cancel a run.
internal sealed class ReplaySession : IDisposable
{
    // Reused Linux slab objects can contain the padding of a prior native stack
    // reference. Zero that memory through Linux's own allocator in both runs.
    const string CommandLine = "console=hvc0 rdinit=/init init_on_alloc=1 init_on_free=1";
    readonly ReplayTrace trace;
    readonly FileStream lease;
    readonly string dir, machineDir;
    readonly ReplayReady? expected;
    readonly object gate = new();
    readonly TaskCompletionSource<bool> stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly ReplayLaunch launch;
    bool opened, started, ready, stopRequested, awaitingSeal, cancelled, closed;
    ReplayResult? result;
    internal ReplayBaseline Baseline { get; }
    internal bool Playing => launch.Playing;

    internal ReplaySession(Instance instance, ReplayLaunch launch, Assets assets, LiveGrants.LaunchGrants grants)
    {
        if (!launch.Valid || (launch.Playing ? launch.InstanceId == instance.Id : launch.Name != instance.Name || launch.InstanceId != instance.Id))
            throw new InvalidDataException("invalid replay activation binding");
        this.launch = launch;
        ReplayStore.CheckMachine(instance, grants);
        var source = Workspace.Get(launch.Name, launch.InstanceId);
        dir = ReplayStore.PathFor(source, launch.Tag);
        machineDir = Workspace.ExistingDir(instance.Name);
        lease = ReplayStore.Lease(dir);
        try
        {
            Baseline = ReplayStore.Baseline(source, launch.Tag);
            if (Baseline.RamMiB != instance.DefaultRam || Baseline.Lightweight != instance.Lightweight ||
                Baseline.Runtime != ReplayStore.Runtime(instance, assets)) throw new InvalidDataException("replay runtime has changed");
            string path = Path.Combine(dir, ReplayStore.TraceFile);
            if (Playing)
            {
                expected = ReplayStore.Ready(dir);
                var file = HotMachineStore.OpenBank(path, expected.Bytes, expected.Sha256);
                try { trace = new(file, writing: false); }
                catch { file.Dispose(); throw; }
            }
            else
            {
                if (!ReplayStore.CanBegin(dir)) throw new InvalidDataException("recording already used");
                var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 64 << 10, FileOptions.SequentialScan);
                try { trace = new(file, writing: true); }
                catch { file.Dispose(); throw; }
            }
        }
        catch { lease.Dispose(); throw; }
    }

    // Workspace.Start holds the machine's storage lease for the whole activation.
    internal static int Run(Instance instance, ReplayLaunch launch)
    {
        var assets = Workspace.ReadAssets("amd64");
        var grants = LiveGrants.OpenForLaunch(instance);
        using var replay = new ReplaySession(instance, launch, assets, grants);
        var resources = new LiveResources(instance, grants, null);
        resources.Validate();
        using var control = new Control(Workspace.Pipe(instance), resources, replay);
        var plan = new BootPlan(Program.Runtime, Workspace.Asset(assets, assets.Initrd), assets.InitrdSha,
            CommandLine, instance.DefaultRam, "interp", Workspace.Asset(assets, assets.Root), instance.RootSha,
            Workspace.OverlayPath(instance.Name), null, false, false, [], 86400, Arch: "amd64", InstanceId: instance.Id,
            Cpus: 1, KernelPath: ReplayStore.Kernel(Program.Runtime), KernelSha256: replay.Baseline.Runtime.Kernel,
            Headless: true, Live: new(instance, resources), HostResources: resources);
        return Broker.Run(plan, Stream.Null, Stream.Null, control, replay: replay);
    }

    // Called with the overlay handle pinned by the normal worker launch path.
    internal void CheckBoot(BootPlan plan, FileStream disk)
    {
        if (plan.Arch != "amd64" || plan.Cpus != 1 || plan.Ram != Baseline.RamMiB || plan.Network || plan.Live == null ||
            plan.Live.Origin != null || plan.Share != null || plan.AllowShm || plan.AllowHostCmds != null ||
            plan.ComputeBridge != null || plan.EgressPolicy != null || plan.Observe || !plan.Headless || plan.Mode != "interp" ||
            plan.Cmdline != CommandLine || plan.Digest != Baseline.Runtime.Initrd ||
            plan.LowerHash != Baseline.Runtime.Root || plan.KernelSha256 != Baseline.Runtime.Kernel)
            throw new InvalidDataException("incompatible replay boot plan");
        disk.Position = 0;
        if (disk.Length != Baseline.DiskBytes || Convert.ToHexStringLower(SHA256.HashData(disk)) != Baseline.DiskSha256)
            throw new InvalidDataException("replay boot disk differs from the captured baseline");
        disk.Position = 0;
    }

    internal byte[] Worker(ushort op, byte[] bytes, Func<ushort, ulong, uint, byte[], byte[]> resource)
    {
        lock (gate)
        {
            if (closed || cancelled || result is { State: "failed" }) throw new IOException("replay is closed");
            try
            {
                if (op == ReplayWire.Open && !opened && bytes is [ReplayWire.Version])
                {
                    opened = true;
                    byte[] response = [ReplayWire.Version, Playing ? ReplayWire.Play : ReplayWire.Record, 0, 0, 0, 0, 0, 0, 0, 0];
                    BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(2), Baseline.EpochNs);
                    return response;
                }
                if (!opened) throw new InvalidDataException("replay worker has not negotiated its version");
                return op switch
                {
                    ReplayWire.Point => Point(bytes),
                    ReplayWire.Input => Input(bytes, resource),
                    ReplayWire.Seal => Seal(bytes),
                    _ => throw new InvalidDataException("unknown replay worker operation"),
                };
            }
            catch (ReplayDiverged e)
            {
                result = new("failed", e.Mismatch.Reason, trace.Records, e.Mismatch.ActualPosition, e.Mismatch);
                throw new IOException("replay diverged", e);
            }
            catch (Exception e) when (e is InvalidDataException or IOException or InvalidOperationException or OverflowException)
            {
                result ??= new("failed", "invalid or exhausted replay trace", trace.Records, trace.LastPosition);
                throw new IOException("replay worker rejected", e);
            }
        }
    }

    byte[] Point(byte[] bytes)
    {
        if (awaitingSeal || ready || bytes.Length != ReplayWire.PointBytes) throw new InvalidDataException("unexpected replay point");
        var position = ReplayWire.Position(bytes);
        if (position.Boundary != 1 && position.Boundary % ReplayWire.CheckEvery != 0)
            throw new InvalidDataException("invalid replay checkpoint cadence");
        trace.Check(bytes);
        started = true;
        awaitingSeal = Playing ? position == expected!.Position : stopRequested;
        return [awaitingSeal ? (byte)1 : (byte)0];
    }

    byte[] Seal(byte[] bytes)
    {
        if (!awaitingSeal || ready || bytes.Length != ReplayWire.SealBytes || ReplayWire.Position(bytes) != trace.LastPosition)
            throw new InvalidDataException("unexpected replay seal");
        trace.Seal(bytes);
        var position = trace.LastPosition;
        if (Playing)
        {
            if (trace.Records != expected!.Records) throw new InvalidDataException("replay record count differs");
            result = new("verified", null, trace.Records, position,
                RamSha256: Convert.ToHexStringLower(bytes.AsSpan(ReplayWire.RamDigestOffset, ReplayWire.HashBytes)),
                DeviceSha256: Convert.ToHexStringLower(bytes.AsSpan(ReplayWire.DeviceDigestOffset, ReplayWire.HashBytes)),
                ConsoleSha256: Convert.ToHexStringLower(bytes.AsSpan(ReplayWire.ConsoleDigestOffset, ReplayWire.HashBytes)));
        }
        else
        {
            var commit = trace.Commit();
            ReplayStore.PublishReady(dir, new(commit.Bytes, commit.Sha256, trace.Records, position));
            trace.Dispose();
            lease.Dispose();
            stopped.TrySetResult(true);
        }
        ready = true;
        awaitingSeal = false;
        return [];
    }

    byte[] Input(byte[] bytes, Func<ushort, ulong, uint, byte[], byte[]> resource)
    {
        if (!started || awaitingSeal || (Playing && ready) || bytes.Length is < ReplayWire.InputHeader or > ReplayWire.InputHeader + ReplayWire.MaxData)
            throw new InvalidDataException("invalid replay input length or state");
        var position = ReplayWire.Position(bytes);
        var key = bytes.AsSpan(ReplayWire.PositionBytes, ReplayWire.KeyBytes);
        ushort operation = BinaryPrimitives.ReadUInt16LittleEndian(key);
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(key[4..]);
        ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(key[8..]);
        int length = bytes.Length - ReplayWire.InputHeader;
        if (BinaryPrimitives.ReadUInt16LittleEndian(key[2..]) != 0 || !(operation switch
        {
            ReplayWire.Entropy => size is > 0 and <= ReplayWire.MaxEntropy && offset == 0 && length == 0,
            2 or 3 => size > 0 && size <= ReplayWire.MaxData && length == 0,
            4 => size > 0 && size == length,
            5 or 10 => offset == 0 && size == 0 && length == 0,
            7 => offset == 0 && size == 0 && length is > 0 and <= 256 * 1024,
            _ => false,
        })) throw new InvalidDataException("unsupported replay resource channel");
        Func<byte[]>? external = null;
        if (!Playing)
            external = operation == ReplayWire.Entropy ? () => RandomNumberGenerator.GetBytes((int)size) :
                () => resource(operation, offset, size, bytes[ReplayWire.InputHeader..]);
        return trace.Exchange(position, operation, bytes.AsSpan(ReplayWire.PositionBytes), external);
    }

    internal Task<Outcome>? Control(Operation request, CancellationToken cancel)
    {
        lock (gate)
        {
            if (request.Op == "replay-status") return Task.FromResult(new Outcome(started ? 0 : 11, ""));
            if (request.Op == "replay-cancel" && Playing)
            {
                cancelled = true;
                return Task.FromResult(new Outcome(0, ""));
            }
            if (request.Op == "replay-seal" && !Playing && request.Path == launch.Tag)
            {
                if (closed || !started || result is { State: "failed" }) return Task.FromResult(new Outcome(-32005, ""));
                stopRequested = true;
                return WaitForSeal(cancel);
            }
            if (request.Op == "live-checkpoint" || Playing && request.Op is not ("daemon-run-id" or "live-status"))
                return Task.FromResult(new Outcome(-32005, ""));
            return null;
        }
    }

    async Task<Outcome> WaitForSeal(CancellationToken cancel)
    {
        try { return new(await stopped.Task.WaitAsync(TimeSpan.FromSeconds(20), cancel) ? 0 : -32005, ""); }
        catch (TimeoutException) { return new(-32005, ""); }
    }

    internal void WorkerExited(uint exit)
    {
        lock (gate)
        {
            if (closed) return;
            closed = true;
            stopped.TrySetResult(ready);
            if (Playing)
            {
                if (!ready || exit != 0)
                {
                    if (result == null || result.State == "verified") result = new("failed",
                        cancelled ? "playback cancelled" : "guest exited before completing replay", trace.Records, trace.LastPosition);
                }
                ReplayStore.Publish(machineDir, ReplayStore.PlaybackResultFile, result! with { ExitCode = exit });
            }
            else if (!ready)
            {
                result ??= new("failed", "guest exited before the recording was sealed", trace.Records, trace.LastPosition);
                ReplayStore.PublishFailure(dir, result with { ExitCode = exit });
            }
        }
    }

    public void Dispose()
    {
        try { WorkerExited(255); }
        finally { trace.Dispose(); lease.Dispose(); }
    }
}
