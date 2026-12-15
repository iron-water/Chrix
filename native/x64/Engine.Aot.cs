// SPDX-License-Identifier: GPL-2.0-or-later
// W1.3 Offline AOT Native DLL Bridge (zero unsafe in C#, single-process safe model).
// Loads a pre-compiled Clang -O3 Win64 DLL (chrix-aot.dll) from the trusted worker
// directory, invokes whole-function AOT slices via normal P/Invoke on the same managed
// thread stack, and maintains 100% SMC/TLB/architectural coherence with Mmu and Cpu.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Chrix.G2;

namespace Chrix.X64;

internal sealed partial class Cpu
{
    const int AotExitCont = 0, AotExitBudget = 1, AotExitFallback = 2, AotExitFault = 3,
              AotExitSmc = 4, AotExitSyscall = 5, AotExitDe = 6, AotExitAlign = 7, AotExitMarkCode = 8,
              AotExitKernelRc = 9;

    [DllImport("chrix-device-shim", ExactSpelling = true, CharSet = CharSet.Unicode)] static extern nint g3_aot_open(string path, uint noDynJit, [Out] uint[] meta4);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern int g3_aot_run(nint ctx, nint state);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern int g3_aot_run_loop(nint ctx, nint state, ulong initCount, uint loopFlags, [Out] ulong[] out6);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_mark(nint ctx, uint vcpuId, uint frame);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_inv(nint ctx, uint frame);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_dynjit_stats(nint ctx, uint vcpuId, out ulong compiles, out ulong steps, out ulong bytes, out ulong flushes);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_prof(nint ctx, [Out] ulong[] out12);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern nint g3_aot_mod(nint ctx);

    sealed class AotLibrary
    {
        internal readonly nint Ctx, Handle;
        internal readonly bool HasDynJit, HasProf;
        internal readonly uint Pages, Entries;
        internal AotLibrary(nint ctx, nint h, uint pages, uint entries, bool hasDynJit, bool hasProf)
        { Ctx = ctx; Handle = h; Pages = pages; Entries = entries; HasDynJit = hasDynJit; HasProf = hasProf; }
        internal int Run(nint state) => g3_aot_run(Ctx, state);
        internal int RunLoop(nint state, ulong initCount, uint loopFlags, ulong[] out6) => g3_aot_run_loop(Ctx, state, initCount, loopFlags, out6);
        internal void MarkCode(uint vcpuId, uint frame) => g3_aot_mark(Ctx, vcpuId, frame);
        internal void Invalidate(uint frame) => g3_aot_inv(Ctx, frame);
        internal void DynJitStats(uint vcpuId, out ulong c, out ulong s, out ulong b, out ulong f) { if (HasDynJit) g3_aot_dynjit_stats(Ctx, vcpuId, out c, out s, out b, out f); else { c = s = b = f = 0; } }
        internal void Prof(ulong[] out12) { if (HasProf) g3_aot_prof(Ctx, out12); }
    }

    internal static string? FindDefaultAotPath()
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (!Sse42.IsSupported || !Avx2.IsSupported || !Fma.IsSupported || !Bmi1.IsSupported || !Bmi2.IsSupported || !Aes.IsSupported || !Pclmulqdq.IsSupported)
            return null;
        string local = Path.Combine(AppContext.BaseDirectory, "chrix-aot.dll");
        if (File.Exists(local)) return local;
        string pathFile = Path.Combine(Environment.CurrentDirectory, "aot.path");
        if (!File.Exists(pathFile)) pathFile = Path.Combine(AppContext.BaseDirectory, "aot.path");
        if (File.Exists(pathFile))
        {
            string candidate = File.ReadAllText(pathFile).Trim();
            if (!string.IsNullOrEmpty(candidate) && Path.IsPathFullyQualified(candidate) && File.Exists(candidate))
                return candidate;
        }
        return null;
    }

    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern int g3_prefetch_module(nint hmod);

    static readonly object AotLoadLock = new();
    static AotLibrary? SharedAot;
    static bool SharedAotTried;
    static int SharedAotPrefetched;

    internal static bool PreloadAot()
    {
        if (!OperatingSystem.IsWindows()) return false;
        if (!Sse42.IsSupported || !Avx2.IsSupported || !Fma.IsSupported || !Bmi1.IsSupported || !Bmi2.IsSupported || !Aes.IsSupported || !Pclmulqdq.IsSupported)
            return false;
        lock (AotLoadLock)
        {
            if (!SharedAotTried) { SharedAot = TryLoadAot(null); SharedAotTried = true; }
            return SharedAot != null;
        }
    }

    internal static void TriggerAotPrefetchAsync(nint handle)
    {
        if (handle == IntPtr.Zero || Interlocked.CompareExchange(ref SharedAotPrefetched, 1, 0) != 0) return;
        _ = Task.Run(() => { try { g3_prefetch_module(handle); } catch { } });
    }

    AotLibrary? aotLib;
    bool aotXmmSynced, aotYmmSynced, aotXmmPending, aotYmmPending;
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    void PullAotXmm()
    {
        r.AsSpan(21, 32).CopyTo(MemoryMarshal.Cast<Vector128<byte>, ulong>(xmm.AsSpan(0, 16)));
        xmmLoaded = true;
        xmmDirty = true;
        aotXmmPending = false;
    }
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    void PullAotYmm()
    {
        r.AsSpan(53, 32).CopyTo(MemoryMarshal.Cast<Vector128<byte>, ulong>(ymmHi.AsSpan(0, 16)));
        ymmLoaded = true;
        ymmDirty = true;
        aotYmmPending = false;
    }
    GCHandle aotStateHandle;
    nint aotStatePtr;
    readonly ulong[] aotCodeFrames = new ulong[(1536 * 256 / 64) + 2];
    const int AotRejectSize = 65536, AotRejectMask = AotRejectSize - 1;
    readonly ulong[] aotRejectKeys = new ulong[AotRejectSize];
    struct NonAotFrameEntry { internal uint Frame, Gen; internal ulong Epoch; }
    const int NonAotCacheSize = 16384, NonAotCacheMask = NonAotCacheSize - 1;
    readonly NonAotFrameEntry[] aotNonAotCache = new NonAotFrameEntry[NonAotCacheSize];
    ~Cpu() { if (aotStateHandle.IsAllocated) aotStateHandle.Free(); }
    internal bool UsingAot => aotLib != null;
    internal bool DiagnoseAotTrace { get; set; }
    ulong aotTraceCounter;
    internal bool IsKnownAotFrame(uint frame) { uint pg = frame >> 12; return (pg >> 6) < (uint)aotCodeFrames.Length && (aotCodeFrames[pg >> 6] & (1UL << (int)(pg & 63))) != 0; }
    void SetKnownAotFrame(uint frame)
    {
        uint pg = frame >> 12;
        if ((pg >> 6) < (uint)aotCodeFrames.Length)
        {
            ulong bit = 1UL << (int)(pg & 63);
            if ((aotCodeFrames[pg >> 6] & bit) == 0)
            {
                aotCodeFrames[pg >> 6] |= bit;
                cacheEpoch += 0x100000000UL;
            }
        }
    }
    void ClearKnownAotFrame(uint frame) { uint pg = frame >> 12; if ((pg >> 6) < (uint)aotCodeFrames.Length) aotCodeFrames[pg >> 6] &= ~(1UL << (int)(pg & 63)); }
    static int AotRejectIdx(uint paddr) => (int)(((paddr * 0x9e3779b1U) >> 16) & AotRejectMask);
    static ulong AotRejectTag(uint paddr, uint fgen) => ((ulong)(fgen + 1U) << 32) | paddr;
    internal bool IsAotRejected(uint paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] == AotRejectTag(paddr, fgen);
    void MarkAotRejected(uint paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] = AotRejectTag(paddr, fgen);
    static int NonAotFrameIdx(uint frame) => (int)(((frame >> 12) * 0x9e3779b1U) >> 18) & NonAotCacheMask;
    bool IsNonAotFrame(uint frame, uint fgen, ulong epoch)
    {
        if (frame == 0) return false;
        ref readonly var e = ref aotNonAotCache[NonAotFrameIdx(frame)];
        return e.Frame == frame && e.Gen == fgen && e.Epoch == epoch;
    }
    void MarkNonAotFrame(uint frame, uint fgen, ulong epoch)
    {
        if (frame == 0) return;
        ref var e = ref aotNonAotCache[NonAotFrameIdx(frame)];
        e.Frame = frame; e.Gen = fgen; e.Epoch = epoch;
    }
    internal uint VcpuId { get; set; }
    internal bool AllowFastSyscall { get; set; } = true;
    internal bool AotBumpKernelEpoch { get; set; } = true;
    internal bool AotForceExecRecheck { get; set; }
    internal int FastKernelRc = -1;
    internal ulong FastHandoffs;
    internal ulong FastSyscalls;
    readonly ulong[] aotLoopOut = new ulong[6];
    static readonly bool FastSyscallEnvEnabled = Environment.GetEnvironmentVariable("CHRIX_NO_FAST_SYSCALL") != "1";
    internal ulong AotSteps;
    internal ulong AotEntries;
    internal ulong AotFallbacks;
    internal ulong AotTlbWalks;
    long aotRunTicks, aotTryCalls, aotSkipNonAot, aotSkipReject, aotZeroDoneFb, aotPosDoneFb, aotYieldCount;
    readonly Dictionary<int, long> aotFbOps = [];

    static AotLibrary? TryLoadAot(string? explicitPath)
    {
        string? target;
        if (explicitPath != null)
        {
            if (!File.Exists(explicitPath)) return null;
            target = explicitPath;
        }
        else
        {
            target = FindDefaultAotPath();
            if (target == null) return null;
        }
        uint[] meta = new uint[4];
        nint ctx = g3_aot_open(target, Environment.GetEnvironmentVariable("CHRIX_NO_DYNJIT") == "1" ? 1u : 0u, meta);
        if (ctx == IntPtr.Zero) return null;
        return new AotLibrary(ctx, g3_aot_mod(ctx), meta[0], meta[1], meta[2] != 0, meta[3] != 0);
    }

    internal bool EnableAot(string? explicitPath = null, bool prefetch = false)
    {
        if (!OperatingSystem.IsWindows() || M.RamOrigin == IntPtr.Zero) return false;
        if (!Sse42.IsSupported || !Avx2.IsSupported || !Fma.IsSupported || !Bmi1.IsSupported || !Bmi2.IsSupported || !Aes.IsSupported || !Pclmulqdq.IsSupported)
            return false;
        AotLibrary? lib;
        if (explicitPath != null)
        {
            lib = TryLoadAot(explicitPath);
        }
        else
        {
            lock (AotLoadLock)
            {
                if (!SharedAotTried) { SharedAot = TryLoadAot(null); SharedAotTried = true; }
                lib = SharedAot;
            }
        }
        if (lib == null) return false;
        if (prefetch && lib.Pages > 0) TriggerAotPrefetchAsync(lib.Handle);
        if (!aotStateHandle.IsAllocated)
        {
            aotStateHandle = GCHandle.Alloc(r, GCHandleType.Pinned);
            aotStatePtr = aotStateHandle.AddrOfPinnedObject();
        }
        r[92] = (ulong)M.RamOrigin;
        r[93] = M.Ram.First | ((ulong)M.Ram.End << 32);
        aotLib = lib;
        M.OnMarkCodeFrame = frame => lib.MarkCode(VcpuId, frame);
        M.OnInvalidateCodeFrame = frame => { ClearKnownAotFrame(frame); lib.Invalidate(frame); };
        M.Ram.OnDmaInvalidateCodeFrame = frame => lib.Invalidate(frame);
        return true;
    }

    const ulong AotMinBudget = 512UL;
    const ulong DynJitMinBudget = 128UL;

    // Attempt to run from current rip inside the verified Clang -O2/-O3 AOT DLL.
    // Returns: 0 = continue in C# (fallback/budget/SMC), 1 = return terminal Kind in outKind.
    int TryRunAot(bool fromYield, bool freshKernel, bool forceRecheck, out Kind outKind)
    {
        outKind = Kind.Budget;
        var lib = aotLib;
        if (lib == null) return 0;
        ulong minBud = (lib.HasDynJit && lib.Pages == 0) ? DynJitMinBudget : AotMinBudget;
        ulong aotPoll = Math.Max(pollAt, minBud);
        if (Left <= aotPoll) return 0;
        bool isUp = !M.Ram.IsSmp;
        ulong curEpoch = M.CurrentEpoch ^ M.CurrentRoot;
        bool hasEntryPa = false;
        uint entryPa = 0, entryFrame = 0, entryGen = 0;
        if (!fromYield)
        {
            hasEntryPa = M.TryPeekExec(rip, out entryPa);
            if (hasEntryPa)
            {
                entryFrame = entryPa & ~4095U;
                entryGen = M.FrameGen(entryFrame);
                if (!lib.HasDynJit && isUp && IsNonAotFrame(entryFrame, entryGen, curEpoch)) { if (diagnoseStats) aotSkipNonAot++; return 0; }
                if (IsAotRejected(entryPa, entryGen)) { if (diagnoseStats) aotSkipReject++; return 0; }
            }
        }
        if (diagnoseStats) aotTryCalls++;

        var s = r; // Unified r[0..15] + AotState[16..100] in a single pinned array (zero GPR copy!)
        bool v3 = V3Active;
        s[16] = rip;
        s[17] = fs;
        s[18] = gs;
        s[19] = flags | ((ulong)mxcsr << 32);
        s[20] = trapAbi;
        uint loopFlags = 0u;
        if (!aotXmmSynced)
        {
            nint nb = nativeBox;
            if (nb != IntPtr.Zero && !xmmLoaded && !vecSynced)
            {
                loopFlags |= 1u; // native memcpy(st->xmm, box.regs+288, 256)
            }
            else
            {
                EnsureXmm(false);
                MemoryMarshal.Cast<Vector128<byte>, ulong>(xmm.AsSpan(0, 16)).CopyTo(s.AsSpan(21, 32));
            }
            aotXmmSynced = true;
        }
        if (v3 && !aotYmmSynced)
        {
            nint nb = nativeBox;
            if (nb != IntPtr.Zero && !ymmLoaded)
            {
                Xcr0 = (ulong)Marshal.ReadInt64(nb, 800);
                loopFlags |= 2u; // native memcpy(st->ymmh, box.ymmh, 256)
            }
            else
            {
                EnsureYmm(false);
                MemoryMarshal.Cast<Vector128<byte>, ulong>(ymmHi.AsSpan(0, 16)).CopyTo(s.AsSpan(53, 32));
            }
            aotYmmSynced = true;
        }
        bool canFast = FastSyscallEnvEnabled && AllowFastSyscall && nativeBox != IntPtr.Zero &&
                       !vecDirty && !xmmDirty && !ymmDirty && !aotXmmPending && !aotYmmPending &&
                       !DiagnoseSyscalls && !DiagnoseAotTrace;
        if (canFast) loopFlags |= 4u;
        if (M.Ram.IsSmp) loopFlags |= 8u;

        s[85] = Left;
        s[86] = aotPoll;
        s[87] = 0; // steps_done
        s[90] = M.CurrentRoot;
        s[91] = M.CurrentEpoch;
        s[94] = M.RamZero | ((ulong)(uint)M.WritesToCode << 32);
        ulong entryFlags = freshKernel ? (forceRecheck ? 2UL : 0UL) : 1UL;
        s[95] = ((v3 ? 1UL : 0UL) << 32) | entryFlags; // entry_flags (output: new_code_frame) | v3_active
        s[96] = ((ulong)VcpuId << 32);  // xmm_dirty=0 | vcpu_id

        bool diag = diagnoseStats;
        int rc;
        ulong totalDone = 0;
        nint statePtr = aotStatePtr;
        var loopOut = aotLoopOut;
        while (true)
        {
            long t0 = diag ? Stopwatch.GetTimestamp() : 0;
            rc = lib.RunLoop(statePtr, Count, loopFlags, loopOut);
            if (diag) aotRunTicks += Stopwatch.GetTimestamp() - t0;
            loopFlags &= ~3u; // initial box XMM/YMM sync only needed once

            ulong fHandoffs = loopOut[1];
            if (fHandoffs != 0)
            {
                ulong fSteps = loopOut[0];
                Steps += fSteps;
                AotSteps += fSteps;
                totalDone += fSteps;
                FastHandoffs += fHandoffs;
                FastSyscalls += loopOut[5];
                if (rc == AotExitKernelRc)
                {
                    if (diag)
                    {
                        AotEntries = s[98];
                        AotFallbacks = s[99];
                        AotTlbWalks = s[100];
                    }
                    FastKernelRc = (int)loopOut[4];
                    outKind = Kind.Budget;
                    return 1;
                }
                // Case A after >=1 fast handoff: sync C# Mmu context (pgd/serial may have changed on fault/task-switch)
                // and update Left/Count to the slice that just ran BEFORE applying s[87]!
                M.Context(s[90], (uint)s[91]);
                Left = loopOut[2];
                Count = loopOut[3];
            }

            ulong done = s[87];
            if (done != 0)
            {
                if (done > Left) throw new InvalidDataException($"AOT budget overrun: done={done} left={Left}");
                Left -= done;
                Count += done;
                Steps += done;
                AotSteps += done;
                totalDone += done;
                s[87] = 0;
            }
            if (fHandoffs != 0 && rc == AotExitBudget && loopOut[4] != 0)
            {
                rip = s[16]; fs = s[17]; gs = s[18];
                flags = (uint)s[19];
                uint newMxI = (uint)(s[19] >> 32);
                if (newMxI != mxcsr) PutMxcsr(newMxI);
                uint vdbI = (uint)s[96];
                if ((vdbI & 1u) != 0) aotXmmPending = true;
                if ((vdbI & 2u) != 0) aotYmmPending = true;
                if (diag) { AotEntries = s[98]; AotFallbacks = s[99]; AotTlbWalks = s[100]; }
                outKind = Kind.Interrupt;
                return 1;
            }
            if (rc == AotExitMarkCode)
            {
                uint frame = (uint)s[95];
                SetKnownAotFrame(frame);
                M.MarkCodeFrameFromAot(frame);
                s[95] = ((v3 ? 1UL : 0UL) << 32) | 1UL; // bit 0 = same kernel slice (do not re-bump kernel_epoch)
                s[85] = Left;
                aotPoll = Math.Max(pollAt, minBud);
                s[86] = aotPoll;
                if (Left > aotPoll) continue;
                rc = AotExitBudget;
            }
            break;
        }

        rip = s[16];
        fs = s[17];
        gs = s[18];
        flags = (uint)s[19];
        uint newMx = (uint)(s[19] >> 32);
        if (newMx != mxcsr) PutMxcsr(newMx);
        uint vecDirtyBits = (uint)s[96];
        if ((vecDirtyBits & 1u) != 0) aotXmmPending = true;
        if ((vecDirtyBits & 2u) != 0) aotYmmPending = true;
        if (diag)
        {
            AotEntries = s[98];
            AotFallbacks = s[99];
            AotTlbWalks = s[100];
        }
        if (DiagnoseAotTrace && (++aotTraceCounter % 5000 == 0))
            Console.Error.WriteLine($"[aot-trace] n={aotTraceCounter} rc={rc} rip=0x{rip:x} steps={Steps} aot={AotSteps} ent={s[98]} fb={s[99]} r0=0x{r[0]:x} r4=0x{r[4]:x}");

        if (diag && rc == AotExitFallback)
        {
            if (totalDone != 0) aotPosDoneFb++; else aotZeroDoneFb++;
            if (M.TryPeekExec(rip, out uint fbPa))
            {
                uint fbf = fbPa & ~4095U;
                bool known = IsKnownAotFrame(fbf);
                int b0 = M.Ram.ReadByteFast(fbPa);
                int b1 = ((fbPa & 4095U) < 4095U) ? M.Ram.ReadByteFast(fbPa + 1U) : 0;
                int key = (known ? 0x10000 : 0) | (b0 << 8) | b1;
                aotFbOps.TryGetValue(key, out long fc); aotFbOps[key] = fc + 1;
            }
        }
        if (totalDone != 0)
        {
            if (hasEntryPa) SetKnownAotFrame(entryFrame);
            if (rc == AotExitFallback && M.TryPeekExec(rip, out uint endPa))
            {
                uint ef = endPa & ~4095U;
                uint eg = M.FrameGen(ef);
                if (!lib.HasDynJit && isUp && !IsKnownAotFrame(ef)) MarkNonAotFrame(ef, eg, curEpoch);
                else MarkAotRejected(endPa, eg);
            }
        }
        else if (rc == AotExitFallback)
        {
            if (hasEntryPa)
            {
                if (!lib.HasDynJit && isUp && !IsKnownAotFrame(entryFrame)) MarkNonAotFrame(entryFrame, entryGen, curEpoch);
                else MarkAotRejected(entryPa, entryGen);
            }
            else if (M.TryPeekExec(rip, out uint missPa) || (isUp && M.TryTranslateExec(rip, out missPa)))
            {
                M.Faulted = false;
                uint mf = missPa & ~4095U;
                uint mg = M.FrameGen(mf);
                if (!lib.HasDynJit && isUp && !IsKnownAotFrame(mf)) MarkNonAotFrame(mf, mg, curEpoch);
                else MarkAotRejected(missPa, mg);
            }
        }
        if (rc == AotExitSmc)
        {
            ClearKnownAotFrame((uint)s[88]);
            M.NotifySmcFromAot((uint)s[88]);
            if (lib.HasDynJit) aotYield = true;
            return 0;
        }
        if (rc == AotExitFault)
        {
            Address = s[88];
            Direction = (uint)s[89];
            outKind = Kind.Fault;
            return 1;
        }
        if (rc == AotExitAlign)
        {
            Address = s[88];
            Direction = (uint)s[89];
            outKind = Kind.Misaligned;
            return 1;
        }
        if (rc == AotExitDe)
        {
            Address = rip;
            Instruction = 0x5844363444450000UL;
            outKind = Kind.Illegal;
            return 1;
        }
        if (rc == AotExitSyscall)
        {
            if (DiagnoseSyscalls && reportedSyscalls.Count < 128 && reportedSyscalls.Add((long)r[0]))
                Console.Error.WriteLine($"[x64-syscall] nr={(long)r[0]} (first use)");
            nint nb = nativeBox;
            if (nb != IntPtr.Zero)
            {
                Marshal.WriteInt64(nb, 64, (long)r[0]);
                Marshal.WriteInt64(nb, 8, (long)r[6]);
                Marshal.WriteInt64(nb, 16, (long)r[2]);
                Marshal.WriteInt64(nb, 24, (long)r[10]);
                Marshal.WriteInt64(nb, 32, (long)r[8]);
                Marshal.WriteInt64(nb, 40, (long)r[9]);
            }
            else
            {
                Put(8 * 8, r[0]); Put(8, r[6]); Put(16, r[2]); Put(24, r[10]); Put(32, r[8]); Put(40, r[9]);
            }
            r[0] = r[7];
            outKind = Kind.Syscall;
            return 1;
        }
        return 0;
    }

    internal string DynJitStatsFragment()
    {
        var lib = aotLib;
        if (lib == null || !lib.HasDynJit) return "";
        lib.DynJitStats(VcpuId, out ulong comp, out ulong stp, out ulong bytes, out ulong flushes);
        string s = $" dynJit=1 dynComp={comp} dynSteps={stp} dynKB={bytes >> 10} dynFlush={flushes} fastSys={FastSyscalls}";
        if (lib.HasProf)
        {
            ulong[] p = new ulong[12];
            lib.Prof(p);
            double tot = Math.Max(1.0, p[0]);
            double compPct = p[1] * 100.0 / tot, vpPct = p[2] * 100.0 / tot, memPct = p[4] * 100.0 / tot;
            double vexPct = p[6] * 100.0 / tot, auxPct = p[8] * 100.0 / tot, dispPct = p[10] * 100.0 / tot;
            double hotPct = Math.Max(0.0, 100.0 - compPct - memPct - vexPct - auxPct - dispPct);
            s += $" prof[comp={compPct:F1}%(vp={vpPct:F1}%/{p[3]}),mem={memPct:F1}%/{p[5]},vex={vexPct:F1}%/{p[7]},aux={auxPct:F1}%/{p[9]},disp={dispPct:F1}%/{p[11]},hot={hotPct:F1}%]";
        }
        return s;
    }
}
