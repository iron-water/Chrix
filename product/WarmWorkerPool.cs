// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

/*
 * Single-use pre-warmed zero-capability AppContainer sandbox pool.
 *
 * Security invariants:
 * - Every standby worker is freshly created with zero disks, zero network, zero shares,
 *   zero capabilities (AppContainer), private hidden desktop, and KILL_ON_JOB_CLOSE Job.
 * - A standby worker is NEVER reused after executing a guest; once claimed and exited,
 *   its Job, stage directory, and AppContainer profile are retired and replaced by a new worker.
 * - Cross-user claims are rejected twice: named pipe client PID verification + kernel SID
 *   equality inside chrix_activate_standby().
 * - If the claiming broker crashes or times out, the pool immediately closes the worker's
 *   KILL_ON_JOB_CLOSE Job and retires its stage/profile.
 */
internal sealed class WarmWorkerPool : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct ChrixLaunchOpts
    {
        internal uint Size;
        internal uint Flags;
        internal nint RamSection;
        internal ulong AffinityMask;
        internal uint PriorityClass;
        internal uint CpuRateCapPct;
        internal uint IoPriority;
        internal uint MemPriority;
        internal nint InitrdSection;
        internal uint InitrdSize;
        internal nint NetWakeEvent;
    }

    [DllImport("chrix-job", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern nint chrix_launch_owned_ex(in Guid session, SafeProcessHandle guardian, nuint ownerJob, string arguments, uint ram, uint machine, nint input, nint output, nint requests, nint responses, in ChrixLaunchOpts opts);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_activate_standby(
        nint handle, uint brokerPid, uint ram,
        nint brokerCin, nint brokerCout, nint brokerReq, nint brokerRsp, nint brokerInitrd, nint brokerRamSec,
        in ChrixLaunchOpts opts,
        out nuint outChildCin, out nuint outChildCout, out nuint outChildReq, out nuint outChildRsp, out nuint outChildInitrd, out nuint outChildRamSec,
        out nuint outBrokerWaitHandle, out nuint outLocalBrokerWaitHandle, out nuint outChildNetWake);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_query_worker_metrics_ex(nint session, out ulong affinityOut, out uint priorityOut, out uint elevatedOut, out uint pidOut, out uint ioPrioOut, out uint wsBoostOut);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern uint chrix_wait(nint session, uint milliseconds, out uint code);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern void chrix_close(nint session);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern uint WaitForSingleObject(nint handle, uint milliseconds);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool CloseHandle(nint handle);

    sealed class StandbySlot : IDisposable
    {
        internal readonly RuntimeOwner Owner;
        internal readonly nint SessionHandle;
        internal readonly AnonymousPipeServerStream ActIn;
        internal readonly AnonymousPipeServerStream ActOut;
        internal readonly uint Machine;
        internal readonly string RuntimeDir;
        internal readonly string? AotPath;
        internal uint WorkerPid;
        internal readonly CancellationTokenSource AbortCts = new();
        internal string Epoch = "";
        internal string Digest = "";
        internal uint BrokerPid;
        internal long ClaimedAtMs;
        int disposed;
        int retired;

        internal bool MarkRetired() => Interlocked.Exchange(ref retired, 1) == 0;

        internal StandbySlot(RuntimeOwner owner, nint session, AnonymousPipeServerStream actIn, AnonymousPipeServerStream actOut, uint machine, string runtimeDir, string? aotPath, uint workerPid)
        {
            Owner = owner;
            SessionHandle = session;
            ActIn = actIn;
            ActOut = actOut;
            Machine = machine;
            RuntimeDir = runtimeDir;
            AotPath = aotPath;
            WorkerPid = workerPid;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try { AbortCts.Cancel(); } catch { }
            try { ActIn.Dispose(); } catch { }
            try { ActOut.Dispose(); } catch { }
            try { if (SessionHandle != 0) chrix_close(SessionHandle); } catch { }
            try { Owner.Dispose(); } catch { }
            try { AbortCts.Dispose(); } catch { }
        }
    }

    readonly string runtimeDir;
    readonly string? aotPath;
    readonly uint machine;
    readonly int targetSize;
    readonly bool allowElevated;
    readonly string? stageRoot;
    readonly ConcurrentQueue<StandbySlot> ready = new();
    readonly ConcurrentDictionary<uint, StandbySlot> activeClaimed = new();
    readonly ConcurrentDictionary<string, uint> activeEpochs = new(StringComparer.Ordinal);
    readonly long[] retireReasons = new long[32];
    readonly CancellationTokenSource stopCts = new();
    readonly SemaphoreSlim refillSignal = new(0, 16);
    readonly Task refillTask;
    int inFlightSpawns;
    int totalSpawned, totalClaimed, totalRetired;
    bool disposed;

    internal int ReadyCount => ready.Count;
    internal int ActiveClaimedCount => activeClaimed.Count;
    internal int TargetSize => targetSize;
    internal int TotalSpawned => Volatile.Read(ref totalSpawned);
    internal int TotalClaimed => Volatile.Read(ref totalClaimed);
    internal int TotalRetired => Volatile.Read(ref totalRetired);

    void NoteRetire(WorkerRetirementReason reason)
    {
        Interlocked.Increment(ref totalRetired);
        int i = (int)reason;
        if ((uint)i < (uint)retireReasons.Length) Interlocked.Increment(ref retireReasons[i]);
    }

    void RetireSlot(StandbySlot slot, WorkerRetirementReason reason)
    {
        if (slot.MarkRetired()) NoteRetire(reason);
        if (slot.Epoch.Length > 0 && activeEpochs.TryGetValue(slot.Epoch, out uint pid) && pid == slot.WorkerPid)
            activeEpochs.TryRemove(slot.Epoch, out _);
        slot.Dispose();
    }

    internal object RetirementStatus()
    {
        var reasons = new Dictionary<string, long>(StringComparer.Ordinal);
        for (int i = 0; i < retireReasons.Length; i++)
        {
            long n = Volatile.Read(ref retireReasons[i]);
            if (n > 0) reasons[WorkerRetirement.Describe((WorkerRetirementReason)i)] = n;
        }
        return new { totalRetired = TotalRetired, reasons, activeLeases = activeEpochs.Count };
    }

    static bool IsHex(string value, int length)
    {
        if (value.Length != length) return false;
        foreach (char c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    // Instance method: the RAM ceiling depends on the pool machine (62 = amd64 up to 8 GiB, 183 = arm64 1536 MiB).
    bool ValidClaimLease(string epoch, string digest, uint ram, string mode, string cmdline)
    {
        if (!IsHex(epoch, 32) || !IsHex(digest, 64)) return false;
        if (mode is not ("interp" or "jit")) return false;
        if (ram < Admission.MinGuestRamMiB || ram > Admission.MaxGuestRamMiBForMachine(machine)) return false;
        if (cmdline.Length > 450) return false;
        foreach (char c in cmdline)
            if (c < ' ' || c > '~' || c == '"' || c == '\\') return false;
        return true;
    }

    internal WarmWorkerPool(string runtimeDir, uint machine, int targetSize, string? aotPath = null, bool allowElevated = false, string? stageRoot = null)
    {
        this.runtimeDir = Path.GetFullPath(runtimeDir);
        this.machine = machine;
        this.targetSize = Math.Clamp(targetSize, 1, 4);
        this.aotPath = string.IsNullOrWhiteSpace(aotPath) ? null : Path.GetFullPath(aotPath);
        this.allowElevated = allowElevated;
        this.stageRoot = stageRoot;
        refillTask = Task.Run(RefillLoop);
        TriggerRefill();
    }

    void TriggerRefill()
    {
        if (disposed || stopCts.IsCancellationRequested) return;
        try { refillSignal.Release(); } catch (SemaphoreFullException) { }
    }

    async Task RefillLoop()
    {
        try
        {
            while (!stopCts.IsCancellationRequested)
            {
                await refillSignal.WaitAsync(stopCts.Token).ConfigureAwait(false);
                while (!stopCts.IsCancellationRequested && ready.Count + Volatile.Read(ref inFlightSpawns) < targetSize)
                {
                    Interlocked.Increment(ref inFlightSpawns);
                    try
                    {
                        var slot = SpawnOne();
                        if (slot != null)
                        {
                            ready.Enqueue(slot);
                            Interlocked.Increment(ref totalSpawned);
                        }
                        else
                        {
                            await Task.Delay(500, stopCts.Token).ConfigureAwait(false);
                            break;
                        }
                    }
                    finally { Interlocked.Decrement(ref inFlightSpawns); }
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    StandbySlot? SpawnOne()
    {
        RuntimeOwner? owner = null;
        AnonymousPipeServerStream? actIn = null;
        AnonymousPipeServerStream? actOut = null;
        nint session = 0;
        try
        {
            owner = RuntimeOwner.Start(runtimeDir, "-", machine, instance: null, kernelOverride: null, aotOverride: aotPath, allowElevatedBroker: allowElevated, zeroCopyInitrd: false, standbyStage: true, stageRoot: stageRoot);
            actIn = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
            actOut = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            var opts = new ChrixLaunchOpts
            {
                Size = (uint)Marshal.SizeOf<ChrixLaunchOpts>(),
                Flags = (allowElevated ? 1u : 0u) | 16u /* StandbyMode */
            };
            session = chrix_launch_owned_ex(owner.Id, owner.Guardian, owner.RemoteJob, "standby", 512u, machine, actIn.ClientSafePipeHandle.DangerousGetHandle(), actOut.ClientSafePipeHandle.DangerousGetHandle(), 0, 0, in opts);
            if (session == 0) throw new IOException("standby worker launch failed");
            actIn.DisposeLocalCopyOfClientHandle();
            actOut.DisposeLocalCopyOfClientHandle();

            // Wait for CLR + shim + AOT preload readiness sentinel ("WARM").
            using var reader = new StreamReader(actOut, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 256, leaveOpen: true);
            string? banner = reader.ReadLineAsync(stopCts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(15), stopCts.Token).GetAwaiter().GetResult();
            if (!string.Equals(banner?.Trim(), "WARM", StringComparison.Ordinal))
                throw new IOException("standby worker did not report WARM");

            chrix_query_worker_metrics_ex(session, out _, out _, out _, out uint pid, out _, out _);
            var slot = new StandbySlot(owner, session, actIn, actOut, machine, runtimeDir, aotPath, pid);
            owner = null; session = 0; actIn = null; actOut = null;
            return slot;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[warm-pool] spawn failed: {ex.GetBaseException().Message}");
            try { actIn?.Dispose(); } catch { }
            try { actOut?.Dispose(); } catch { }
            try { if (session != 0) chrix_close(session); } catch { }
            try { owner?.Dispose(); } catch { }
            return null;
        }
    }

    internal object HandleClaim(uint verifiedClientPid, JsonElement req, NamedPipeServerStream? pipeServer = null)
    {
        if (disposed) return new { ok = false, error = "warm pool shutting down" };
        uint reqMachine = req.GetProperty("machine").GetUInt32();
        string reqRuntime = Path.GetFullPath(req.GetProperty("runtime").GetString() ?? "");
        string? reqAot = req.TryGetProperty("aotPath", out var apEl) && apEl.ValueKind == JsonValueKind.String ? apEl.GetString() : null;
        if (!string.IsNullOrWhiteSpace(reqAot)) reqAot = Path.GetFullPath(reqAot);
        if (reqMachine != machine || !string.Equals(reqRuntime, runtimeDir, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(reqAot ?? "", aotPath ?? "", StringComparison.OrdinalIgnoreCase))
            return new { ok = false, error = "warm pool configuration mismatch" };

        // Optional inline pinned-digest verification (1-RPC fast path): verified BEFORE dequeuing any standby slot.
        bool inlineVerified = false;
        if (req.TryGetProperty("initrdPath", out var ipEl) && ipEl.ValueKind == JsonValueKind.String)
        {
            string initrdPath = ipEl.GetString() ?? "";
            string reqDigest = req.TryGetProperty("digest", out var dgEl) ? (dgEl.GetString() ?? "") : "";
            if (!SharedCacheService.TryVerifyFileForClient(initrdPath, reqDigest, pipeServer, out bool matched, out _, out string? vErr))
                return new { ok = false, verifyFallback = true, error = vErr ?? "verify fallback" };
            if (!matched)
                return new { ok = false, digestMismatch = true, error = "initrd sha256 mismatch" };
            inlineVerified = true;
        }

        if (!ready.TryDequeue(out var slot))
        {
            TriggerRefill();
            return new { ok = false, error = "warm pool empty" };
        }

        // Verify standby worker is still alive before activating.
        if (chrix_wait(slot.SessionHandle, 0, out _) != 258u /* WAIT_TIMEOUT */)
        {
            RetireSlot(slot, WorkerRetirementReason.StandbyExpired);
            TriggerRefill();
            return new { ok = false, error = "standby slot expired" };
        }

        string epoch = "";
        try
        {
            uint ram = req.GetProperty("ram").GetUInt32();
            string digest = req.GetProperty("digest").GetString() ?? "";
            string cmdline = req.GetProperty("cmdline").GetString() ?? "";
            string mode = req.GetProperty("mode").GetString() ?? "";
            epoch = req.GetProperty("epoch").GetString() ?? "";
            if (!ValidClaimLease(epoch, digest, ram, mode, cmdline))
            {
                RetireSlot(slot, WorkerRetirementReason.ClaimRejected);
                TriggerRefill();
                return new { ok = false, error = "warm pool invalid claim lease" };
            }
            if (!activeEpochs.TryAdd(epoch, 0))
            {
                RetireSlot(slot, WorkerRetirementReason.ClaimRejected);
                TriggerRefill();
                return new { ok = false, error = "warm pool lease already active" };
            }
            nint brokerCin = (nint)req.GetProperty("cin").GetUInt64();
            nint brokerCout = (nint)req.GetProperty("cout").GetUInt64();
            nint brokerReq = (nint)req.GetProperty("req").GetUInt64();
            nint brokerRsp = (nint)req.GetProperty("rsp").GetUInt64();
            nint brokerInitrd = req.TryGetProperty("initrd", out var inEl) ? (nint)inEl.GetUInt64() : 0;
            nint brokerInitrdSec = req.TryGetProperty("initrdSection", out var isEl) ? (nint)isEl.GetUInt64() : 0;
            uint initrdSize = req.TryGetProperty("initrdSize", out var izEl) ? izEl.GetUInt32() : 0u;
            bool useInitSec = brokerInitrdSec != 0 && initrdSize > 0;
            if (useInitSec)
            {
                ulong cap = Math.Min((ulong)ram << 19, 0xFFFFFFFFUL);
                if (initrdSize > cap)
                {
                    activeEpochs.TryRemove(epoch, out _);
                    RetireSlot(slot, WorkerRetirementReason.ClaimRejected);
                    TriggerRefill();
                    return new { ok = false, error = "warm pool invalid initrd section size" };
                }
                brokerInitrd = 0;
            }
            nint brokerRamSec = req.TryGetProperty("ramSection", out var rsEl) ? (nint)rsEl.GetUInt64() : 0;
            nint brokerNetWake = req.TryGetProperty("netWake", out var nwEl) ? (nint)nwEl.GetUInt64() : 0;

            var opts = new ChrixLaunchOpts
            {
                Size = (uint)Marshal.SizeOf<ChrixLaunchOpts>(),
                Flags = req.TryGetProperty("flags", out var flEl) ? flEl.GetUInt32() : 0u,
                RamSection = 0,
                AffinityMask = req.TryGetProperty("affinityMask", out var afEl) ? afEl.GetUInt64() : 0UL,
                PriorityClass = req.TryGetProperty("priorityClass", out var prEl) ? prEl.GetUInt32() : 0u,
                CpuRateCapPct = req.TryGetProperty("cpuRateCapPct", out var ccEl) ? ccEl.GetUInt32() : 0u,
                IoPriority = req.TryGetProperty("ioPriority", out var ioEl) ? ioEl.GetUInt32() : 0u,
                MemPriority = req.TryGetProperty("memPriority", out var mpEl) ? mpEl.GetUInt32() : 0u,
                InitrdSection = useInitSec ? brokerInitrdSec : 0,
                InitrdSize = useInitSec ? initrdSize : 0u,
                NetWakeEvent = brokerNetWake,
            };

            if (chrix_activate_standby(
                slot.SessionHandle, verifiedClientPid, ram,
                brokerCin, brokerCout, brokerReq, brokerRsp, brokerInitrd, brokerRamSec,
                in opts,
                out nuint cIn, out nuint cOut, out nuint cReq, out nuint cRsp, out nuint cInitrd, out nuint cRam,
                out nuint brokerWait, out nuint localBrokerWait, out nuint cNetWake) == 0)
            {
                activeEpochs.TryRemove(epoch, out _);
                RetireSlot(slot, WorkerRetirementReason.ActivationRefused);
                TriggerRefill();
                return new { ok = false, error = "standby activation refused" };
            }

            string payload = JsonSerializer.Serialize(new
            {
                digest,
                cmdline,
                ram,
                mode,
                epoch,
                cin = (ulong)cIn,
                cout = (ulong)cOut,
                req = (ulong)cReq,
                rsp = (ulong)cRsp,
                initrd = useInitSec ? 0UL : (ulong)cInitrd,
                initrdSection = useInitSec ? (ulong)cInitrd : 0UL,
                initrdSize = useInitSec ? initrdSize : 0u,
                ramSection = (ulong)cRam,
                netWake = (ulong)cNetWake
            });
            byte[] lineBytes = Encoding.UTF8.GetBytes(payload + "\n");
            slot.ActIn.Write(lineBytes);
            slot.ActIn.Flush();
            slot.ActIn.Dispose();

            chrix_query_worker_metrics_ex(slot.SessionHandle, out ulong appliedAff, out uint appliedPrio, out uint workerElev, out uint workerPid, out uint appliedIo, out uint wsBoost);
            if (workerPid == 0)
            {
                activeEpochs.TryRemove(epoch, out _);
                RetireSlot(slot, WorkerRetirementReason.ActivationRefused);
                TriggerRefill();
                return new { ok = false, error = "standby activation refused" };
            }
            slot.WorkerPid = workerPid;
            slot.Epoch = epoch;
            slot.Digest = digest;
            slot.BrokerPid = verifiedClientPid;
            slot.ClaimedAtMs = Environment.TickCount64;
            activeEpochs[epoch] = workerPid;
            activeClaimed[workerPid] = slot;
            Interlocked.Increment(ref totalClaimed);

            // Reap worker & retire stage/profile automatically when worker exits, broker dies, or broker releases.
            _ = Task.Run(() => ReapClaimedSlot(slot, (nint)localBrokerWait));
            TriggerRefill();

            return new
            {
                ok = true,
                claimed = true,
                fastVerify = inlineVerified,
                workerWaitHandle = (ulong)brokerWait,
                workerPid,
                leaseEpoch = epoch,
                appliedAffinity = appliedAff,
                appliedPriority = appliedPrio,
                workerElevated = workerElev,
                appliedIoPriority = appliedIo,
                workingSetBoosted = wsBoost,
                retiredTotal = TotalRetired
            };
        }
        catch (Exception ex)
        {
            if (epoch.Length > 0) activeEpochs.TryRemove(epoch, out _);
            RetireSlot(slot, WorkerRetirementReason.ActivationRefused);
            TriggerRefill();
            return new { ok = false, error = ex.GetBaseException().Message };
        }
    }

    internal object HandleRelease(uint workerPid)
    {
        if (activeClaimed.TryRemove(workerPid, out var slot))
        {
            // Dispose Job + AppContainer profile retirement asynchronously so the broker returns immediately.
            _ = Task.Run(() => RetireSlot(slot, WorkerRetirementReason.Release));
            return new { ok = true, released = true, workerPid, leaseEpoch = slot.Epoch };
        }
        return new { ok = true, released = false, workerPid };
    }

    void ReapClaimedSlot(StandbySlot slot, nint localBrokerWait)
    {
        var reason = WorkerRetirementReason.WorkerExited;
        try
        {
            while (!slot.AbortCts.IsCancellationRequested)
            {
                if (localBrokerWait != 0 && WaitForSingleObject(localBrokerWait, 0) == 0u)
                {
                    reason = WorkerRetirementReason.BrokerGone;
                    break;
                }
                if (chrix_wait(slot.SessionHandle, 50, out _) != 258u)
                {
                    reason = WorkerRetirementReason.WorkerExited;
                    break;
                }
            }
            if (slot.AbortCts.IsCancellationRequested) reason = WorkerRetirementReason.PoolDisposed;
        }
        finally
        {
            if (localBrokerWait != 0) CloseHandle(localBrokerWait);
            activeClaimed.TryRemove(slot.WorkerPid, out _);
            RetireSlot(slot, reason);
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        stopCts.Cancel();
        try { refillSignal.Release(); } catch { }
        try { refillTask.Wait(3000); } catch { }
        while (ready.TryDequeue(out var slot)) RetireSlot(slot, WorkerRetirementReason.PoolDisposed);
        foreach (var kv in activeClaimed.ToArray())
        {
            if (activeClaimed.TryRemove(kv.Key, out var s)) RetireSlot(s, WorkerRetirementReason.PoolDisposed);
        }
        activeEpochs.Clear();
        refillSignal.Dispose();
        stopCts.Dispose();
    }
}
