// SPDX-License-Identifier: GPL-2.0-or-later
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

    static volatile bool dataExportMissing;

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_activate_standby_data(
        nint handle, uint brokerPid, uint ram,
        nint brokerCin, nint brokerCout, nint brokerReq, nint brokerRsp, nint brokerInitrd, nint brokerRamSec,
        in ChrixLaunchOpts opts,
        out nuint outChildCin, out nuint outChildCout, out nuint outChildReq, out nuint outChildRsp, out nuint outChildInitrd, out nuint outChildRamSec,
        out nuint outBrokerWaitHandle, out nuint outLocalBrokerWaitHandle, out nuint outChildNetWake,
        [In, MarshalAs(UnmanagedType.LPArray, SizeConst = 3)] ulong[] broker3,
        [Out, MarshalAs(UnmanagedType.LPArray, SizeConst = 3)] ulong[] child3);

    // The separate entrypoint is required: no opt-in flag or fallback through
    // the ordinary activation API can ever grant live process access.
    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_activate_live_standby(
        nint handle, SafePipeHandle pipe, uint ram,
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
        internal readonly uint WorkerPid;
        internal nuint BrokerWait;
        internal string Epoch = "";
        internal uint BrokerPid;
        internal volatile bool ReleaseRequested;

        internal StandbySlot(RuntimeOwner owner, nint session, AnonymousPipeServerStream actIn, AnonymousPipeServerStream actOut, uint workerPid)
        {
            Owner = owner;
            SessionHandle = session;
            ActIn = actIn;
            ActOut = actOut;
            WorkerPid = workerPid;
        }

        public void Dispose()
        {
            if (BrokerWait != 0) CloseHandle((nint)BrokerWait);
            try { ActIn.Dispose(); } catch { }
            try { ActOut.Dispose(); } catch { }
            try { if (SessionHandle != 0) chrix_close(SessionHandle); } catch { }
            try { Owner.Dispose(); } catch { }
        }
    }

    readonly string runtimeDir;
    readonly string? aotPath;
    readonly uint machine;
    readonly int targetSize;
    readonly bool allowElevated, quiet;
    readonly string? stageRoot;
    // A slot has one owner at a time: refill queue, claim, then reaper. Only
    // that owner may wait on or close the native session. Keep the epoch until
    // retirement completes so shutdown can also drain claims in transition.
    readonly object gate = new();
    readonly Queue<StandbySlot> ready = new();
    readonly Dictionary<uint, StandbySlot> activeClaimed = new();
    readonly HashSet<string> activeEpochs = new(StringComparer.OrdinalIgnoreCase);
    readonly long[] retireReasons = new long[32];
    readonly CancellationTokenSource stopCts = new();
    readonly SemaphoreSlim refillSignal = new(0, 1);
    readonly Task refillTask;
    int totalSpawned, totalClaimed, liveClaimed, totalRetired, spawnFailures;
    volatile bool disposed;
    bool accepting = true;

    internal bool HasWork { get { lock (gate) return activeEpochs.Count != 0; } }
    internal bool TrySealIfIdle()
    {
        lock (gate)
        {
            if (activeEpochs.Count != 0) return false;
            accepting = false;
            return true;
        }
    }

    internal int ReadyCount { get { lock (gate) return ready.Count; } }
    internal int ActiveClaimedCount { get { lock (gate) return activeClaimed.Count; } }
    internal int SpawnFailures => Volatile.Read(ref spawnFailures);
    internal int TargetSize => targetSize;
    internal int TotalSpawned => Volatile.Read(ref totalSpawned);
    internal int LiveClaimed => Volatile.Read(ref liveClaimed);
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
        slot.Dispose();
        NoteRetire(reason);
        if (slot.Epoch.Length == 0) return;
        lock (gate)
        {
            activeEpochs.Remove(slot.Epoch);
            Monitor.PulseAll(gate);
        }
    }

    internal object RetirementStatus()
    {
        var reasons = new Dictionary<string, long>(StringComparer.Ordinal);
        for (int i = 0; i < retireReasons.Length; i++)
        {
            long n = Volatile.Read(ref retireReasons[i]);
            if (n > 0) reasons[WorkerRetirement.Describe((WorkerRetirementReason)i)] = n;
        }
        lock (gate) return new { totalRetired = TotalRetired, reasons, activeLeases = activeEpochs.Count };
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

    internal WarmWorkerPool(string runtimeDir, uint machine, int targetSize, string? aotPath = null, bool allowElevated = false, string? stageRoot = null, bool quiet = false)
    {
        this.runtimeDir = Path.GetFullPath(runtimeDir);
        this.machine = machine;
        this.targetSize = Math.Clamp(targetSize, 1, 4);
        this.aotPath = string.IsNullOrWhiteSpace(aotPath) ? null : Path.GetFullPath(aotPath);
        this.allowElevated = allowElevated;
        this.quiet = quiet;
        this.stageRoot = stageRoot;
        refillTask = Task.Run(RefillLoop);
    }

    async Task RefillLoop()
    {
        var token = stopCts.Token;
        int retrySeconds = 1;
        try
        {
            while (!token.IsCancellationRequested)
            {
                // A standby may die without a claim. Probe only queued slots,
                // under the same lock as dequeue, and retire outside the lock.
                List<StandbySlot>? stale = null;
                lock (gate)
                {
                    for (int i = ready.Count; i > 0; --i)
                    {
                        var slot = ready.Dequeue();
                        if (chrix_wait(slot.SessionHandle, 0, out _) == 258u) ready.Enqueue(slot);
                        else (stale ??= []).Add(slot);
                    }
                }
                if (stale != null)
                    foreach (var slot in stale) RetireSlot(slot, WorkerRetirementReason.StandbyExpired);

                while (!token.IsCancellationRequested && ReadyCount < targetSize)
                {
                    var slot = SpawnOne();
                    if (slot == null)
                    {
                        // A request burst must not bypass the retry deadline.
                        Interlocked.Increment(ref spawnFailures);
                        await Task.Delay(TimeSpan.FromSeconds(retrySeconds), token).ConfigureAwait(false);
                        retrySeconds = Math.Min(retrySeconds * 2, 60);
                        continue;
                    }
                    retrySeconds = 1;
                    lock (gate) ready.Enqueue(slot);
                    Interlocked.Increment(ref totalSpawned);
                }
                await refillSignal.WaitAsync(TimeSpan.FromSeconds(10), token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    StandbySlot? SpawnOne()
    {
        RuntimeOwner? owner = null;
        AnonymousPipeServerStream? actIn = null;
        AnonymousPipeServerStream? actOut = null;
        nint session = 0;
        try
        {
            owner = RuntimeOwner.Start(runtimeDir, "-", machine, instance: null, kernelOverride: null, aotOverride: aotPath, allowElevatedBroker: allowElevated, zeroCopyInitrd: false, standbyStage: true, stageRoot: stageRoot, token: stopCts.Token, quiet: quiet);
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

            if (chrix_query_worker_metrics_ex(session, out _, out _, out uint elevated, out uint pid, out _, out _) == 0
                || elevated != 0 || pid == 0 || chrix_wait(session, 0, out _) != 258u)
                throw new IOException("invalid standby worker");
            var slot = new StandbySlot(owner, session, actIn, actOut, pid);
            owner = null; session = 0; actIn = null; actOut = null;
            return slot;
        }
        catch (Exception ex)
        {
            // Closing the Job first wakes a pending synchronous banner read.
            try { if (session != 0) chrix_close(session); } catch { }
            try { actIn?.Dispose(); } catch { }
            try { actOut?.Dispose(); } catch { }
            try { owner?.Dispose(); } catch { }
            if (!quiet && !stopCts.IsCancellationRequested)
                Console.Error.WriteLine($"[warm-pool] spawn failed: {ex.GetBaseException().Message}");
            return null;
        }
    }

    // A typed success reply lets the transport abandon an undelivered claim
    // without parsing JSON or affecting a previous lease from the same broker.
    internal sealed record ClaimReply(bool fastVerify, ulong workerWaitHandle, uint workerPid, string leaseEpoch,
        ulong appliedAffinity, uint appliedPriority, uint workerElevated, uint appliedIoPriority,
        uint workingSetBoosted, int retiredTotal)
    {
        public bool ok => true;
        public bool claimed => true;
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
        public bool liveChild { get; init; }
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public ulong[]? dataHandles { get; init; }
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

        bool live = req.GetProperty("op").GetString() == LiveWarmPeer.Operation;
        var brokerData = live || dataExportMissing ? null : SharedCacheService.ReadDataHandles(req);
        if (live && (pipeServer == null || !allowElevated || machine != 62 || reqAot != null || req.TryGetProperty("initrdPath", out _)
            || !req.TryGetProperty("brokerPid", out var pid) || pid.GetUInt32() != verifiedClientPid))
            return new { ok = false, error = "live standby unavailable" };
        using var broker = live ? LiveWarmPeer.VerifyBroker(verifiedClientPid) : null;

        // Optional inline pinned-digest verification (1-RPC fast path): verified BEFORE dequeuing any standby slot.
        bool inlineVerified = false;
        if (req.TryGetProperty("initrdPath", out var ipEl) && ipEl.ValueKind == JsonValueKind.String)
        {
            string initrdPath = ipEl.GetString() ?? "";
            string reqDigest = req.TryGetProperty("digest", out var dgEl) ? (dgEl.GetString() ?? "") : "";
            if (!SharedCacheService.TryVerifyFileForClient(initrdPath, reqDigest, pipeServer, out bool matched, out _, out _, out _, out string? vErr))
                return new { ok = false, verifyFallback = true, error = vErr ?? "verify fallback" };
            if (!matched)
                return new { ok = false, digestMismatch = true, error = "initrd sha256 mismatch" };
            inlineVerified = true;
        }

        uint ram = req.GetProperty("ram").GetUInt32();
        string digest = req.GetProperty("digest").GetString() ?? "";
        string cmdline = req.GetProperty("cmdline").GetString() ?? "";
        string mode = req.GetProperty("mode").GetString() ?? "";
        string epoch = req.GetProperty("epoch").GetString() ?? "";
        if (!ValidClaimLease(epoch, digest, ram, mode, cmdline))
            return new { ok = false, error = "warm pool invalid claim lease" };

        nint brokerCin = (nint)req.GetProperty("cin").GetUInt64();
        nint brokerCout = (nint)req.GetProperty("cout").GetUInt64();
        nint brokerReq = (nint)req.GetProperty("req").GetUInt64();
        nint brokerRsp = (nint)req.GetProperty("rsp").GetUInt64();
        nint brokerInitrd = req.TryGetProperty("initrd", out var inEl) ? (nint)inEl.GetUInt64() : 0;
        nint brokerInitrdSec = req.TryGetProperty("initrdSection", out var isEl) ? (nint)isEl.GetUInt64() : 0;
        uint initrdSize = req.TryGetProperty("initrdSize", out var izEl) ? izEl.GetUInt32() : 0u;
        bool useInitSec = brokerInitrdSec != 0;
        if (useInitSec != (initrdSize > 0) || initrdSize > (ulong)ram << 19)
            return new { ok = false, error = "warm pool invalid initrd section size" };
        if (useInitSec) brokerInitrd = 0;
        if (verifiedClientPid == 0 || brokerCin == 0 || brokerCout == 0 || brokerReq == 0 || brokerRsp == 0
            || (!useInitSec && brokerInitrd == 0))
            return new { ok = false, error = "warm pool missing broker handles" };
        nint brokerRamSec = req.TryGetProperty("ramSection", out var rsEl) ? (nint)rsEl.GetUInt64() : 0;
        nint brokerNetWake = req.TryGetProperty("netWake", out var nwEl) ? (nint)nwEl.GetUInt64() : 0;
        if (live && (mode != "jit" || brokerRamSec != 0))
            return new { ok = false, error = "incompatible live worker configuration" };

        var opts = new ChrixLaunchOpts
        {
            Size = (uint)Marshal.SizeOf<ChrixLaunchOpts>(),
            Flags = req.TryGetProperty("flags", out var flEl) ? flEl.GetUInt32() : 0u,
            AffinityMask = req.TryGetProperty("affinityMask", out var afEl) ? afEl.GetUInt64() : 0UL,
            PriorityClass = req.TryGetProperty("priorityClass", out var prEl) ? prEl.GetUInt32() : 0u,
            CpuRateCapPct = req.TryGetProperty("cpuRateCapPct", out var ccEl) ? ccEl.GetUInt32() : 0u,
            IoPriority = req.TryGetProperty("ioPriority", out var ioEl) ? ioEl.GetUInt32() : 0u,
            MemPriority = req.TryGetProperty("memPriority", out var mpEl) ? mpEl.GetUInt32() : 0u,
            InitrdSection = brokerInitrdSec,
            InitrdSize = initrdSize,
            NetWakeEvent = brokerNetWake,
        };

        StandbySlot slot;
        lock (gate)
        {
            if (disposed || !accepting) return new { ok = false, error = "warm pool shutting down" };
            if (ready.Count == 0) return new { ok = false, error = "warm pool empty" };
            if (!activeEpochs.Add(epoch)) return new { ok = false, error = "warm pool lease already active" };
            slot = ready.Dequeue();
            slot.Epoch = epoch;
            slot.BrokerPid = verifiedClientPid;
            if (refillSignal.CurrentCount == 0) refillSignal.Release();
        }

        bool handedOff = false, liveActivated = false;
        var failure = WorkerRetirementReason.ActivationRefused;
        try
        {
            if (chrix_wait(slot.SessionHandle, 0, out _) != 258u)
            {
                failure = WorkerRetirementReason.StandbyExpired;
                return new { ok = false, error = "standby slot expired" };
            }
            nuint cIn, cOut, cReq, cRsp, cInitrd, cRam, brokerWait, cNetWake;
            if (broker != null && !LiveWarmPeer.Matches(broker, verifiedClientPid))
                return new { ok = false, error = "live broker exited" };
            ulong[]? childData = null;
            int Ordinary() => chrix_activate_standby(slot.SessionHandle, verifiedClientPid, ram,
                brokerCin, brokerCout, brokerReq, brokerRsp, brokerInitrd, brokerRamSec, in opts,
                out cIn, out cOut, out cReq, out cRsp, out cInitrd, out cRam,
                out brokerWait, out slot.BrokerWait, out cNetWake);
            int activated;
            if (live)
                activated = chrix_activate_live_standby(slot.SessionHandle, pipeServer!.SafePipeHandle, ram,
                    brokerCin, brokerCout, brokerReq, brokerRsp, brokerInitrd, brokerRamSec, in opts,
                    out cIn, out cOut, out cReq, out cRsp, out cInitrd, out cRam,
                    out brokerWait, out slot.BrokerWait, out cNetWake);
            else if (brokerData != null)
            {
                childData = new ulong[3];
                try
                {
                    activated = chrix_activate_standby_data(slot.SessionHandle, verifiedClientPid, ram,
                        brokerCin, brokerCout, brokerReq, brokerRsp, brokerInitrd, brokerRamSec, in opts,
                        out cIn, out cOut, out cReq, out cRsp, out cInitrd, out cRam,
                        out brokerWait, out slot.BrokerWait, out cNetWake, brokerData, childData);
                }
                catch (EntryPointNotFoundException)
                {
                    // Only a missing export is known not to have touched this
                    // single-use slot. Never retry a native activation failure.
                    dataExportMissing = true;
                    activated = Ordinary();
                }
                if (!SharedCacheService.ValidDataHandles(childData)) childData = null;
            }
            else activated = Ordinary();
            if (activated == 0) return new { ok = false, error = "standby activation refused" };
            liveActivated = live;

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

            if (chrix_query_worker_metrics_ex(slot.SessionHandle, out ulong appliedAff, out uint appliedPrio, out uint workerElev,
                out uint workerPid, out uint appliedIo, out uint wsBoost) == 0 || workerPid != slot.WorkerPid || workerElev != 0)
                throw new IOException("standby activation refused");

            lock (gate)
            {
                if (disposed) throw new IOException("warm pool shutting down");
                activeClaimed.Add(workerPid, slot);
                _ = Task.Run(() => ReapClaimedSlot(slot));
                handedOff = true;
                Interlocked.Increment(ref totalClaimed);
                if (live) Interlocked.Increment(ref liveClaimed);
            }

            return new ClaimReply(inlineVerified, (ulong)brokerWait, workerPid, epoch, appliedAff, appliedPrio,
                workerElev, appliedIo, wsBoost, TotalRetired) { liveChild = live, dataHandles = childData };
        }
        catch (Exception ex)
        {
            // After a live transfer the dedicated broker must terminate on
            // failure. It owns the remote handle even if no reply was read.
            if (liveActivated) return new { ok = false, activated = true, error = "live activation aborted" };
            return new { ok = false, error = ex.GetBaseException().Message };
        }
        finally
        {
            if (!handedOff) RetireSlot(slot, failure);
        }
    }

    internal void Abandon(ClaimReply reply)
    {
        lock (gate)
            if (activeClaimed.TryGetValue(reply.workerPid, out var slot) && slot.Epoch == reply.leaseEpoch)
                slot.ReleaseRequested = true;
    }

    internal object HandleRelease(uint workerPid, uint verifiedClientPid)
    {
        lock (gate)
        {
            if (!activeClaimed.TryGetValue(workerPid, out var slot) || slot.ReleaseRequested)
                return new { ok = true, released = false, workerPid };
            if (slot.BrokerPid != verifiedClientPid)
                return new { ok = false, error = "broker PID mismatch" };
            // The reaper alone closes the session after chrix_wait returns.
            slot.ReleaseRequested = true;
            return new { ok = true, released = true, workerPid, leaseEpoch = slot.Epoch };
        }
    }

    async Task ReapClaimedSlot(StandbySlot slot)
    {
        var reason = WorkerRetirementReason.WorkerExited;
        try
        {
            while (!disposed && !slot.ReleaseRequested)
            {
                if (WaitForSingleObject((nint)slot.BrokerWait, 0) != 258u)
                {
                    reason = WorkerRetirementReason.BrokerGone;
                    break;
                }
                if (chrix_wait(slot.SessionHandle, 0, out _) != 258u) break;
                await Task.Delay(50).ConfigureAwait(false);
            }
            if (disposed) reason = WorkerRetirementReason.PoolDisposed;
            else if (slot.ReleaseRequested) reason = WorkerRetirementReason.Release;
        }
        finally
        {
            lock (gate) activeClaimed.Remove(slot.WorkerPid);
            RetireSlot(slot, reason);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
        }
        stopCts.Cancel();
        try { refillTask.GetAwaiter().GetResult(); }
        finally
        {
            StandbySlot[] remaining;
            lock (gate)
            {
                remaining = ready.ToArray();
                ready.Clear();
            }
            foreach (var slot in remaining) RetireSlot(slot, WorkerRetirementReason.PoolDisposed);
            lock (gate)
                while (activeEpochs.Count != 0) Monitor.Wait(gate);
            refillSignal.Dispose();
            stopCts.Dispose();
        }
    }
}
