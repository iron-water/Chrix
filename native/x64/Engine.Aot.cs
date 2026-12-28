// SPDX-License-Identifier: GPL-2.0-or-later
// W1.3 Offline AOT Native DLL Bridge (zero unsafe in C#, single-process safe model).
// Loads a pre-compiled Clang -O3 Win64 DLL (chrix-aot.dll) from the trusted worker
// directory, invokes whole-function AOT slices via normal P/Invoke on the same managed
// thread stack, and maintains 100% SMC/TLB/architectural coherence with Mmu and Cpu.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Text.Json;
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
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_mark(nint ctx, uint vcpuId, ulong frame);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_inv(nint ctx, ulong frame);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_dynjit_stats(nint ctx, uint vcpuId, out ulong compiles, out ulong steps, out ulong bytes, out ulong flushes);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern void g3_aot_prof(nint ctx, [Out] ulong[] out12);
    [DllImport("chrix-device-shim", ExactSpelling = true)] static extern nint g3_aot_mod(nint ctx);

    // ABI 2 exports chrix_aot_translate_v2 (64-bit frame out); ABI 1 DLLs keep
    // chrix_aot_translate_v1 (32-bit frame) and only load for small arenas.
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int NativeWalkFn(nint state, ulong va, uint access, out ulong frame, out byte writable);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int NativeWalkV1Fn(nint state, ulong va, uint access, out uint frame, out byte writable);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int BindFrameRegistryFn(nint codeFrames, nint frameGens, nint epochs, uint pageCount);

    sealed class AotLibrary
    {
        internal readonly nint Ctx, Handle;
        internal readonly bool HasDynJit, HasProf, Abi2;
        internal readonly uint Pages, Entries;
        internal readonly AotProofState ProofState;
        internal readonly string ProofDetail;
        readonly NativeWalkFn? nativeWalk;
        readonly NativeWalkV1Fn? nativeWalkV1;
        readonly BindFrameRegistryFn? bindFrameRegistry;
        internal AotLibrary(nint ctx, nint h, uint pages, uint entries, bool hasDynJit, bool hasProf, bool abi2,
                            NativeWalkFn? walk, NativeWalkV1Fn? walkV1, BindFrameRegistryFn? bindRegistry, AotProofState proofState, string proofDetail)
        { Ctx = ctx; Handle = h; Pages = pages; Entries = entries; HasDynJit = hasDynJit; HasProf = hasProf; Abi2 = abi2; nativeWalk = walk; nativeWalkV1 = walkV1; bindFrameRegistry = bindRegistry; ProofState = proofState; ProofDetail = proofDetail; }
        internal int Run(nint state) => g3_aot_run(Ctx, state);
        internal int RunLoop(nint state, ulong initCount, uint loopFlags, ulong[] out6) => g3_aot_run_loop(Ctx, state, initCount, loopFlags, out6);
        internal void MarkCode(uint vcpuId, ulong frame) => g3_aot_mark(Ctx, vcpuId, frame);
        internal void Invalidate(ulong frame) => g3_aot_inv(Ctx, frame);
        internal void DynJitStats(uint vcpuId, out ulong c, out ulong s, out ulong b, out ulong f) { if (HasDynJit) g3_aot_dynjit_stats(Ctx, vcpuId, out c, out s, out b, out f); else { c = s = b = f = 0; } }
        internal void Prof(ulong[] out12) { if (HasProf) g3_aot_prof(Ctx, out12); }
        internal bool SharesFrames => bindFrameRegistry != null;
        // A module's JIT caches retain frame-generation pointers for its lifetime.
        // Retain each successfully bound registry even for an explicit DLL path.
        static readonly Dictionary<nint, Physical> owners = new();
        internal bool Attach(Physical ram)
        {
            if (bindFrameRegistry == null) return nativeWalk == null && nativeWalkV1 == null; // legacy ABI v1 pair
            if (nativeWalk == null && nativeWalkV1 == null) return false;
            lock (AotLoadLock)
            {
                if (owners.TryGetValue(Handle, out var owner)) return ReferenceEquals(owner, ram);
                if (ram.NativeInvalidate != null) return false;
                // Physical allocates all three arrays on the pinned object heap.
                if (bindFrameRegistry(Marshal.UnsafeAddrOfPinnedArrayElement(ram.SharedCodeFrames, 0),
                                      Marshal.UnsafeAddrOfPinnedArrayElement(ram.SharedFrameGen, 0),
                                      Marshal.UnsafeAddrOfPinnedArrayElement(ram.SharedFrameEpochs, 0),
                                      checked((uint)(ram.End >> 12))) != 1) return false;
                owners.Add(Handle, ram);
                ram.NativeInvalidate = Invalidate;
                return true;
            }
        }
        internal bool Walk(nint state, ulong va, uint access, out ulong frame, out bool writable)
        {
            frame = 0; writable = false;
            if (nativeWalk != null)
            {
                byte w;
                int ok = nativeWalk(state, va, access, out frame, out w);
                writable = w != 0;
                return ok != 0;
            }
            if (nativeWalkV1 != null)
            {
                byte w;
                int ok = nativeWalkV1(state, va, access, out uint f, out w);
                frame = f;
                writable = w != 0;
                return ok != 0;
            }
            return false;
        }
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
            if (SharedAot != null && SharedAot.Handle != IntPtr.Zero && Interlocked.CompareExchange(ref SharedAotPrefetched, 1, 0) == 0)
            {
                try { _ = g3_prefetch_module(SharedAot.Handle); } catch { }
            }
            return SharedAot != null;
        }
    }

    // The worker and all its vCPUs share one loaded library for this activation.
    // A pre-metering AOT library charges REP iterations, so its scheduling count
    // cannot be exposed through the public retiredInstructions counter.
    internal static bool HasArchitecturalSteps()
    {
        if (!PreloadAot()) return true;
        return NativeLibrary.TryGetExport(SharedAot!.Handle, "chrix_aot_architectural_steps_v1", out nint address) && address != 0;
    }

    internal static void TriggerAotPrefetchAsync(nint handle)
    {
        if (handle == IntPtr.Zero || Interlocked.CompareExchange(ref SharedAotPrefetched, 1, 0) != 0) return;
        _ = Task.Run(() => { try { g3_prefetch_module(handle); } catch { } });
    }

    AotLibrary? aotLib;

    // W1.1/W4 AotState backing store. r[0..100] is pinned once and handed to the DLL
    // as AotState*, so the vector file the DLL edits IS the array Engine.cs owns:
    //   AotState.xmm  @ byte 168 -> r[21..52]     AotState.ymmh @ byte 424 -> r[53..84]
    // ABI 1 was 808 bytes (101 words). ABI 2 appends three 64-bit words at r[101..103]:
    //   ram_first @ byte 808, ram_end @ byte 816, ram_zero @ byte 824 (sizeof==832).
    // The first 808 bytes stay byte-compatible: ABI 1 DLLs (limited to 1536 MiB RAM)
    // keep reading the packed 32-bit lanes, ABI 2 DLLs read the full 64-bit words.
    // The views below mirror tools/aot/aot_runtime.h _Static_asserts and replace the
    // bare 21/53 word literals on the AOT boundary. There is no second array and no
    // pull/push step: the interpreter's xmm/ymmHi register names are spans over these
    // very words, and TryRunAot marks them loaded+dirty on exit so the flush paths
    // keep a single direction of truth. Any drift fails closed in EnableAot.
    internal const int AotStateAbi1Bytes = 808;
    internal const int AotStateBytes = 832, AotXmmByte = 168, AotYmmhByte = 424, AotVcpuIdByte = 772;
    internal const int AotRamFirstByte = 808, AotRamEndByte = 816, AotRamZeroByte = 824;
    internal const int AotStateWords = AotStateBytes / 8, AotXmmWord = AotXmmByte / 8, AotYmmhWord = AotYmmhByte / 8;
    internal const int AotRamFirstWord = AotRamFirstByte / 8, AotRamEndWord = AotRamEndByte / 8, AotRamZeroWord = AotRamZeroByte / 8;
    internal const int AotVecLanes = 16, AotVecWords = AotVecLanes * 2;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Span<Vector128<byte>> AotXmmView() => MemoryMarshal.Cast<ulong, Vector128<byte>>(r.AsSpan(AotXmmWord, AotVecWords));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Span<Vector128<byte>> AotYmmHiView() => MemoryMarshal.Cast<ulong, Vector128<byte>>(r.AsSpan(AotYmmhWord, AotVecWords));

    // The interpreter register names are spans over the same AotState words.
    // There is no second xmm/ymmHi array and no state-copy boundary between
    // native execution and the managed oracle.
    Span<Vector128<byte>> xmm => AotXmmView();
    Span<Vector128<byte>> ymmHi => AotYmmHiView();

    // Null when the managed views match the C ABI word for word; otherwise the reason.
    // Proves the alias (not just equal values): every lane must start on its own word.
    internal string? AotLayoutMismatch()
    {
        // The source-level test mirrors the C static assertions for fixed
        // offsets. Runtime checks cover the object and vector view sizes.
        if (r.Length != AotStateWords) return $"backing words {r.Length} != {AotStateWords}";
        // ABI 2 appends ram_first/ram_end/ram_zero as full words at r[101..103]
        // (AotRamFirstWord/AotRamEndWord/AotRamZeroWord); the source-level layout test
        // and the C _Static_asserts pin those offsets.
        // AotXmmWord/AotYmmhWord/AotVecWords are mirrored by the source-level
        // layout test and the C header static assertions.
        if (Unsafe.SizeOf<Vector128<byte>>() != 16) return $"Vector128<byte> is {Unsafe.SizeOf<Vector128<byte>>()} bytes, expected 16";
        Span<Vector128<byte>> xv = AotXmmView(), yv = AotYmmHiView();
        if (xv.Length != AotVecLanes || yv.Length != AotVecLanes)
            return $"view lanes xmm={xv.Length} ymmh={yv.Length} != {AotVecLanes}";
        for (int i = 0; i < AotVecLanes; i++)
        {
            if (!Unsafe.AreSame(ref Unsafe.As<Vector128<byte>, ulong>(ref xv[i]), ref r[AotXmmWord + i * 2]))
                return $"xmm lane {i} does not alias r[{AotXmmWord + i * 2}]";
            if (!Unsafe.AreSame(ref Unsafe.As<Vector128<byte>, ulong>(ref yv[i]), ref r[AotYmmhWord + i * 2]))
                return $"ymmh lane {i} does not alias r[{AotYmmhWord + i * 2}]";
        }
        return null;
    }

    nint aotStatePtr;
    uint lastManagedSmc;

    // The high word is the native running SMC count. Add only new managed
    // invalidations, so a cold instruction cannot rewind the native counter.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    void MergeManagedSmc()
    {
        uint current = unchecked((uint)M.WritesToCode);
        uint delta = unchecked(current - lastManagedSmc);
        if (delta != 0)
        {
            r[94] = unchecked(r[94] + ((ulong)delta << 32));
            lastManagedSmc = current;
        }
    }
    // Code-frame ownership is centralized in Mmu.Ram.SharedCodeFrames. This
    // CPU keeps only the rejection and fallback caches that are not shared
    // state. AOT and the managed oracle therefore consult one C# registry.
    const int AotRejectSize = 65536, AotRejectMask = AotRejectSize - 1;
    readonly ulong[] aotRejectKeys = new ulong[AotRejectSize];
    struct NonAotFrameEntry { internal ulong Frame; internal uint Gen; internal ulong Epoch; }
    const int NonAotCacheSize = 16384, NonAotCacheMask = NonAotCacheSize - 1;
    readonly NonAotFrameEntry[] aotNonAotCache = new NonAotFrameEntry[NonAotCacheSize];
    internal bool UsingAot => aotLib != null;
    internal bool DiagnoseAotTrace { get; set; }
    ulong aotTraceCounter;
    internal bool IsKnownAotFrame(ulong frame) => M.IsCodeFrame(frame);
    void SetKnownAotFrame(ulong frame)
    {
        if (M.MarkCodeFrameFromAot(frame)) cacheEpoch += 0x100000000UL;
    }
    static int AotRejectIdx(ulong paddr) => (int)(((paddr * 0x9e3779b97f4a7c15UL) >> 48) & (uint)AotRejectMask);
    static ulong AotRejectTag(ulong paddr, uint fgen) => unchecked((paddr * 0x9e3779b97f4a7c15UL) ^ ((ulong)fgen * 0xbf58476d1ce4e5b9UL));
    internal bool IsAotRejected(ulong paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] == AotRejectTag(paddr, fgen);
    void MarkAotRejected(ulong paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] = AotRejectTag(paddr, fgen);
    static int NonAotFrameIdx(ulong frame) => (int)(((frame >> 12) * 0x9e3779b97f4a7c15UL) >> 50) & NonAotCacheMask;
    bool IsNonAotFrame(ulong frame, uint fgen, ulong epoch)
    {
        if (frame == 0) return false;
        ref readonly var e = ref aotNonAotCache[NonAotFrameIdx(frame)];
        return e.Frame == frame && e.Gen == fgen && e.Epoch == epoch;
    }
    void MarkNonAotFrame(ulong frame, uint fgen, ulong epoch)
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
    static readonly bool NativeLoopEnabled = Environment.GetEnvironmentVariable("CHRIX_NO_NATIVE_LOOP") != "1";
    internal ulong AotManagedReturns;
    internal ulong AotSteps;
    internal ulong AotEntries;
    internal ulong AotFallbacks;
    internal ulong AotTlbWalks;
    long aotRunTicks, aotTryCalls, aotSkipNonAot, aotSkipReject, aotZeroDoneFb, aotPosDoneFb, aotYieldCount;
    readonly Dictionary<int, long> aotFbOps = [];

    // PDF 6.2/6.3 loader-side proof tag gate. The DLL exports chrix_aot_rule_identity
    // (tools/aot/aot_jitcache.h JitRuleIdentity, 48 bytes, unchanged layout) and carries
    // the adjacent chrix-aot.json sidecar (compilerVersion 9, ruleAbi 1, boolean
    // incdecJcc/aluJcc/singlePage/ruleStats flags, dllSha256, buildId, arithmeticProof).
    // The v2 arithmeticProof is {ruleId:'chrix.dynjit.v2', ruleIds:[...4 rules...],
    // scope, manifestSha256, rulesSha256, solverVersion:'5.5.0', runtimeVerified:false};
    // developer builds may carry arithmeticProof=null. Z3 metadata is auxiliary,
    // so feature bits can be enabled after differential/oracle coverage without a
    // solver digest. A nonzero solver or digest still declares a proof identity.
    // Enabling a proof identity without the matching v2 proof (missing or
    // mismatched rules/version/digest, or an old proof) rejects the DLL. Legacy DLLs
    // without the export stay compatible as a controlled fallback, and every rejection
    // returns null so the checked C# path runs instead.
    // Host-only: reads no guest memory, normal managed thread stack, same-thread return.
    internal enum AotProofState { Rejected, Legacy, DevUnproven, ProofVerified }
    internal enum AotRuleIdentityProbe { ExportMissing, ExportInvalid, ExportValid }

    internal readonly struct AotProofVerdict
    {
        internal readonly bool Accepted;
        internal readonly AotProofState State;
        internal readonly string Detail;
        internal AotProofVerdict(bool accepted, AotProofState state, string detail)
        { Accepted = accepted; State = state; Detail = detail; }
    }

    internal static class AotProofGate
    {
        internal const int IdentityBytes = 48;
        internal const ushort RuleAbi = 1;
        internal const int ManifestCompilerVersion = 10;
        const int LegacyCompilerVersion = 9;
        internal const ushort FeatureIncDecJcc = 1, FeatureRuleStats = 2, FeatureAluJcc = 4, FeatureSinglePage = 8;
        internal const ushort FeatureMask = FeatureIncDecJcc | FeatureRuleStats | FeatureAluJcc | FeatureSinglePage;
        internal const ushort FeatureProofGated = FeatureIncDecJcc | FeatureAluJcc | FeatureSinglePage;
        internal const string RequiredShaEnv = "CHRIX_REQUIRED_PROOF_SHA256";
        internal const string ProofRuleId = "chrix.dynjit.v2";
        internal const string SolverVersion = "5.5.0";
        internal const uint SolverVersionPacked = (5u << 16) | (5u << 8);
        internal static readonly string[] ProofRuleIds =
        {
            "x64.incdec-reg.jcc.dead.v1",
            "x64.alu-reg.jcc.v1",
            "x64.memory.single-page.v1",
            "runtime.lifecycle.v1",
        };

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        delegate int RuleIdentityFn(nint outIdentity);

        enum ManifestRead { Missing, Invalid, Ok }

        sealed class ProofManifest
        {
            internal string? DllSha256;
            internal bool HasCompilerVersion; internal int CompilerVersion;
            internal bool HasBuildId; internal ulong BuildId;
            internal bool HasRuleAbi; internal int RuleAbi;
            internal bool HasIncDecJcc, IncDecJcc, HasRuleStats, RuleStats, HasAluJcc, AluJcc, HasSinglePage, SinglePage;
            internal bool HasDllBytes; internal long DllBytes;
            internal bool HasPages; internal long Pages;
            internal bool HasEntries; internal long Entries;
            internal bool ProofDeclared; internal string? ProofSha256; internal string? ProofRuleId;
            internal string[]? ProofRuleIds; internal string? ProofScope;
            internal string? ProofRulesSha256; internal string? ProofSolverVersion;
        }

        internal static AotProofVerdict ValidateLoaded(string dllPath, nint moduleHandle, uint pages, uint entries)
        {
            AotRuleIdentityProbe probe = ReadRuleIdentity(moduleHandle, out byte[] identity);
            return Validate(dllPath, probe, identity, pages, entries, Environment.GetEnvironmentVariable(RequiredShaEnv));
        }

        // P/Invoke-style call of the DLL export on the current managed thread stack; the
        // 48-byte output lives in a pinned host array (no unsafe, no guest pointer).
        internal static AotRuleIdentityProbe ReadRuleIdentity(nint moduleHandle, out byte[] identity)
        {
            identity = Array.Empty<byte>();
            if (moduleHandle == IntPtr.Zero) return AotRuleIdentityProbe.ExportMissing;
            if (!NativeLibrary.TryGetExport(moduleHandle, "chrix_aot_rule_identity", out nint fn) || fn == IntPtr.Zero)
                return AotRuleIdentityProbe.ExportMissing;
            byte[] buf = new byte[IdentityBytes];
            GCHandle pin = default;
            try
            {
                pin = GCHandle.Alloc(buf, GCHandleType.Pinned);
                int rc = Marshal.GetDelegateForFunctionPointer<RuleIdentityFn>(fn)(pin.AddrOfPinnedObject());
                if (rc == 0) return AotRuleIdentityProbe.ExportInvalid;
            }
            catch { return AotRuleIdentityProbe.ExportInvalid; }
            finally { if (pin.IsAllocated) pin.Free(); }
            identity = buf;
            return AotRuleIdentityProbe.ExportValid;
        }

        internal static AotProofVerdict Validate(string dllPath, AotRuleIdentityProbe probe, byte[]? identity,
                                                uint pages, uint entries, string? requiredProofSha)
        {
            string? required = null;
            if (!string.IsNullOrEmpty(requiredProofSha))
            {
                string pin = requiredProofSha.Trim().ToLowerInvariant();
                if (!IsLowerSha256(pin)) return Reject($"{RequiredShaEnv} is not a 64-digit hex SHA-256");
                required = pin;
            }
            ManifestRead mr = ReadManifest(dllPath, out ProofManifest? manifest);
            if (mr == ManifestRead.Invalid) return Reject("adjacent chrix-aot.json is malformed");
            bool manifestProof = manifest != null && manifest.ProofDeclared;
            bool manifestIdentity = manifest != null && (manifest.HasBuildId || manifest.HasRuleAbi);

            if (probe == AotRuleIdentityProbe.ExportInvalid)
                return Reject("chrix_aot_rule_identity export returned an invalid identity");
            if (probe == AotRuleIdentityProbe.ExportMissing)
            {
                if (manifestProof) return Reject("manifest declares arithmeticProof but DLL has no rule identity export");
                if (manifestIdentity) return Reject("manifest declares rule identity but DLL has no rule identity export");
                if (manifest != null && (manifest.IncDecJcc || manifest.RuleStats || manifest.AluJcc || manifest.SinglePage))
                    return Reject("manifest declares rule features but DLL has no rule identity export");
                if (manifest != null && manifest.HasCompilerVersion && manifest.CompilerVersion >= LegacyCompilerVersion)
                    return Reject($"manifest compilerVersion {manifest.CompilerVersion} requires a rule identity export");
                if (required != null) return Reject($"proof required by {RequiredShaEnv} but DLL has no rule identity export");
                if (manifest != null)
                {
                    string? legacyErr = CheckDllDigest(dllPath, manifest, false);
                    if (legacyErr != null) return Reject(legacyErr);
                }
                return Accept(AotProofState.Legacy, "legacy DLL (no chrix_aot_rule_identity export)");
            }

            byte[] id = identity ?? Array.Empty<byte>();
            if (id.Length != IdentityBytes) return Reject("rule identity has an unexpected size");
            ReadOnlySpan<byte> raw = id;
            ushort abi = BinaryPrimitives.ReadUInt16LittleEndian(raw);
            ushort features = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(2));
            uint solver = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(4));
            ulong buildId = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(8));
            ReadOnlySpan<byte> digest = raw.Slice(16, 32);
            bool digestNonZero = false;
            foreach (byte b in digest) { if (b != 0) { digestNonZero = true; break; } }
            if (abi != RuleAbi) return Reject($"rule identity rule_abi {abi} != {RuleAbi}");
            if (buildId == 0) return Reject("rule identity build_id is zero");
            if ((features & ~FeatureMask) != 0) return Reject($"rule identity has unknown feature bits 0x{features:x}");
            if (solver == 0)
            {
                if (digestNonZero) return Reject("rule identity carries a proof digest without a solver version");
                // Z3 is auxiliary. Enabled rules without solver metadata are
                // accepted as DevUnproven after the differential/oracle gate.
            }
            else if (!digestNonZero) return Reject("rule identity carries a solver version without a proof digest");
            bool declaresProof = solver != 0 || digestNonZero;
            string identitySha = Convert.ToHexStringLower(digest);

            if (mr == ManifestRead.Missing)
            {
                if (required != null) return Reject($"proof required by {RequiredShaEnv} but adjacent manifest is missing");
                if (declaresProof) return Reject("DLL declares a proof identity but adjacent manifest is missing");
                return Accept(AotProofState.DevUnproven, $"unproven developer build build={buildId:x16} features=0x{features:x}");
            }

            ProofManifest m = manifest!;
            if (!m.HasCompilerVersion) return Reject("manifest is missing compilerVersion");
            if (m.CompilerVersion is not (ManifestCompilerVersion or LegacyCompilerVersion))
                return Reject($"manifest compilerVersion {m.CompilerVersion} != {ManifestCompilerVersion}");
            if (!m.HasRuleAbi) return Reject("manifest is missing ruleAbi");
            if (m.RuleAbi != abi) return Reject($"manifest ruleAbi {m.RuleAbi} != DLL rule identity {abi}");
            if (!m.HasBuildId) return Reject("manifest is missing buildId");
            if (m.BuildId != buildId) return Reject($"manifest buildId {m.BuildId:x16} != DLL rule identity {buildId:x16}");
            if (!m.HasIncDecJcc) return Reject("manifest is missing incdecJcc");
            if (!m.HasRuleStats) return Reject("manifest is missing ruleStats");
            if (!m.HasAluJcc) return Reject("manifest is missing aluJcc");
            if (!m.HasSinglePage) return Reject("manifest is missing singlePage");
            ushort manifestFeatures = (ushort)((m.IncDecJcc ? FeatureIncDecJcc : 0) | (m.RuleStats ? FeatureRuleStats : 0) |
                                               (m.AluJcc ? FeatureAluJcc : 0) | (m.SinglePage ? FeatureSinglePage : 0));
            if (manifestFeatures != features)
                return Reject($"manifest feature flags 0x{manifestFeatures:x} != DLL rule identity 0x{features:x}");
            if (m.HasPages && m.Pages != pages)
                return Reject($"manifest pages {m.Pages} != DLL page count {pages}");
            if (m.HasEntries && m.Entries != entries)
                return Reject($"manifest entries {m.Entries} != DLL entry count {entries}");
            string? digestErr = CheckDllDigest(dllPath, m, declaresProof || required != null);
            if (digestErr != null) return Reject(digestErr);

            if (!m.ProofDeclared)
            {
                if (declaresProof) return Reject("DLL declares a proof identity but manifest arithmeticProof is null");
                if (required != null) return Reject($"proof required by {RequiredShaEnv} but manifest arithmeticProof is null");
                return Accept(AotProofState.DevUnproven, $"unproven developer build build={buildId:x16} features=0x{features:x}");
            }

            // v2 arithmeticProof contract. Old proofs (ruleId x64.incdec-reg.jcc.dead.v1,
            // no ruleIds/rulesSha256/solverVersion) and any missing or mismatched rule,
            // version or digest are rejected whenever a proof is declared, which covers
            // every DLL that enables a proof-gated feature.
            if (!string.Equals(m.ProofRuleId, ProofRuleId, StringComparison.Ordinal))
                return Reject($"manifest arithmeticProof ruleId {m.ProofRuleId} != {ProofRuleId} (legacy or unknown proof)");
            if (m.ProofRuleIds == null) return Reject("manifest arithmeticProof is missing ruleIds");
            if (m.ProofRuleIds.Length != ProofRuleIds.Length)
                return Reject($"manifest arithmeticProof ruleIds has {m.ProofRuleIds.Length} entries, expected {ProofRuleIds.Length}");
            for (int i = 0; i < ProofRuleIds.Length; i++)
                if (!string.Equals(m.ProofRuleIds[i], ProofRuleIds[i], StringComparison.Ordinal))
                    return Reject($"manifest arithmeticProof ruleIds[{i}] {m.ProofRuleIds[i]} != {ProofRuleIds[i]}");
            if (string.IsNullOrWhiteSpace(m.ProofScope)) return Reject("manifest arithmeticProof is missing scope");
            if (m.ProofRulesSha256 == null) return Reject("manifest arithmeticProof is missing rulesSha256");
            if (!TryParseSolverVersion(m.ProofSolverVersion, out uint manifestSolver))
                return Reject("manifest arithmeticProof solverVersion is missing or malformed");
            if (!string.Equals(m.ProofSolverVersion, SolverVersion, StringComparison.Ordinal) || manifestSolver != SolverVersionPacked)
                return Reject($"manifest arithmeticProof solverVersion {m.ProofSolverVersion} != {SolverVersion}");
            if (solver != SolverVersionPacked || manifestSolver != solver)
                return Reject($"manifest arithmeticProof solverVersion {m.ProofSolverVersion} != DLL rule identity solver {FormatSolver(solver)}");
            if (!string.Equals(m.ProofSha256, identitySha, StringComparison.Ordinal))
                return Reject($"manifest arithmeticProof {m.ProofSha256} != DLL rule identity digest {identitySha}");
            if (required != null && !string.Equals(required, identitySha, StringComparison.Ordinal))
                return Reject($"{RequiredShaEnv} {required} != DLL proof digest {identitySha}");
            return Accept(AotProofState.ProofVerified,
                          $"proof={identitySha} rule={m.ProofRuleId} rules={m.ProofRulesSha256} build={buildId:x16} features=0x{features:x} solver={m.ProofSolverVersion}");
        }

        static ManifestRead ReadManifest(string dllPath, out ProofManifest? manifest)
        {
            manifest = null;
            string jsonPath;
            try { jsonPath = Path.ChangeExtension(Path.GetFullPath(dllPath), ".json"); }
            catch { return ManifestRead.Missing; }
            if (!File.Exists(jsonPath)) return ManifestRead.Missing;
            byte[] bytes;
            try
            {
                if (new FileInfo(jsonPath).Length > (4L << 20)) return ManifestRead.Invalid;
                bytes = File.ReadAllBytes(jsonPath);
            }
            catch (IOException) { return ManifestRead.Missing; }
            catch (UnauthorizedAccessException) { return ManifestRead.Missing; }
            catch { return ManifestRead.Invalid; }
            try
            {
                using JsonDocument doc = JsonDocument.Parse(bytes);
                JsonElement root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return ManifestRead.Invalid;
                var m = new ProofManifest();
                if (root.TryGetProperty("dllSha256", out JsonElement el))
                {
                    if (el.ValueKind != JsonValueKind.String) return ManifestRead.Invalid;
                    string? sha = el.GetString();
                    if (!IsLowerSha256(sha)) return ManifestRead.Invalid;
                    m.DllSha256 = sha;
                }
                if (root.TryGetProperty("compilerVersion", out el))
                {
                    if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int cv)) return ManifestRead.Invalid;
                    m.HasCompilerVersion = true; m.CompilerVersion = cv;
                }
                if (root.TryGetProperty("buildId", out el))
                {
                    if (el.ValueKind != JsonValueKind.String || !TryParseHexU64(el.GetString(), out ulong b))
                        return ManifestRead.Invalid;
                    m.HasBuildId = true; m.BuildId = b;
                }
                if (root.TryGetProperty("ruleAbi", out el))
                {
                    if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int a)) return ManifestRead.Invalid;
                    m.HasRuleAbi = true; m.RuleAbi = a;
                }
                if (!TryReadBool(root, "incdecJcc", out m.IncDecJcc, out m.HasIncDecJcc)) return ManifestRead.Invalid;
                if (!TryReadBool(root, "ruleStats", out m.RuleStats, out m.HasRuleStats)) return ManifestRead.Invalid;
                if (!TryReadBool(root, "aluJcc", out m.AluJcc, out m.HasAluJcc)) return ManifestRead.Invalid;
                if (!TryReadBool(root, "singlePage", out m.SinglePage, out m.HasSinglePage)) return ManifestRead.Invalid;
                if (root.TryGetProperty("dllBytes", out el))
                {
                    if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out long n) || n < 0)
                        return ManifestRead.Invalid;
                    m.HasDllBytes = true; m.DllBytes = n;
                }
                if (root.TryGetProperty("pages", out el))
                {
                    if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out long n) || n < 0)
                        return ManifestRead.Invalid;
                    m.HasPages = true; m.Pages = n;
                }
                if (root.TryGetProperty("entries", out el))
                {
                    if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out long n) || n < 0)
                        return ManifestRead.Invalid;
                    m.HasEntries = true; m.Entries = n;
                }
                if (root.TryGetProperty("arithmeticProof", out el) && el.ValueKind != JsonValueKind.Null)
                {
                    if (el.ValueKind != JsonValueKind.Object) return ManifestRead.Invalid;
                    if (!el.TryGetProperty("manifestSha256", out JsonElement shaEl) || shaEl.ValueKind != JsonValueKind.String)
                        return ManifestRead.Invalid;
                    string? proofSha = shaEl.GetString();
                    if (!IsLowerSha256(proofSha) || IsZeroSha(proofSha!)) return ManifestRead.Invalid;
                    if (!el.TryGetProperty("ruleId", out JsonElement ruleEl) || ruleEl.ValueKind != JsonValueKind.String ||
                        string.IsNullOrEmpty(ruleEl.GetString())) return ManifestRead.Invalid;
                    if (!el.TryGetProperty("runtimeVerified", out JsonElement rvEl) ||
                        (rvEl.ValueKind != JsonValueKind.True && rvEl.ValueKind != JsonValueKind.False))
                        return ManifestRead.Invalid;
                    if (rvEl.GetBoolean()) return ManifestRead.Invalid;
                    if (el.TryGetProperty("scope", out JsonElement scopeEl))
                    {
                        if (scopeEl.ValueKind != JsonValueKind.String) return ManifestRead.Invalid;
                        m.ProofScope = scopeEl.GetString();
                    }
                    if (el.TryGetProperty("ruleIds", out JsonElement idsEl))
                    {
                        if (idsEl.ValueKind != JsonValueKind.Array) return ManifestRead.Invalid;
                        var ids = new List<string>();
                        foreach (JsonElement item in idsEl.EnumerateArray())
                        {
                            if (item.ValueKind != JsonValueKind.String) return ManifestRead.Invalid;
                            string? rid = item.GetString();
                            if (string.IsNullOrEmpty(rid)) return ManifestRead.Invalid;
                            ids.Add(rid!);
                        }
                        m.ProofRuleIds = ids.ToArray();
                    }
                    if (el.TryGetProperty("rulesSha256", out JsonElement rshaEl))
                    {
                        if (rshaEl.ValueKind != JsonValueKind.String) return ManifestRead.Invalid;
                        string? rsha = rshaEl.GetString();
                        if (!IsLowerSha256(rsha) || IsZeroSha(rsha!)) return ManifestRead.Invalid;
                        m.ProofRulesSha256 = rsha;
                    }
                    if (el.TryGetProperty("solverVersion", out JsonElement svEl))
                    {
                        if (svEl.ValueKind != JsonValueKind.String) return ManifestRead.Invalid;
                        m.ProofSolverVersion = svEl.GetString();
                    }
                    m.ProofDeclared = true; m.ProofSha256 = proofSha; m.ProofRuleId = ruleEl.GetString();
                }
                manifest = m;
                return ManifestRead.Ok;
            }
            catch (JsonException) { return ManifestRead.Invalid; }
        }

        static string? CheckDllDigest(string dllPath, ProofManifest manifest, bool requireSha)
        {
            long length;
            try { length = new FileInfo(dllPath).Length; }
            catch { return "cannot stat AOT DLL for digest check"; }
            if (manifest.HasDllBytes && manifest.DllBytes != length)
                return $"DLL size {length} != manifest dllBytes {manifest.DllBytes}";
            if (manifest.DllSha256 == null)
                return requireSha ? "manifest is missing dllSha256 for a proof-gated DLL" : null;
            string? actual = TryHashFile(dllPath);
            if (actual == null) return "cannot read AOT DLL for dllSha256 check";
            if (!string.Equals(actual, manifest.DllSha256, StringComparison.Ordinal))
                return $"DLL sha256 {actual} != manifest dllSha256 {manifest.DllSha256}";
            return null;
        }

        static string? TryHashFile(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                                              1 << 16, FileOptions.SequentialScan);
                return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fs));
            }
            catch { return null; }
        }

        static bool TryReadBool(JsonElement root, string name, out bool value, out bool present)
        {
            value = false; present = false;
            if (!root.TryGetProperty(name, out JsonElement el)) return true;
            present = true;
            if (el.ValueKind == JsonValueKind.True) { value = true; return true; }
            if (el.ValueKind == JsonValueKind.False) { value = false; return true; }
            return false;
        }

        // Solver versions are packed as major<<16 | minor<<8 | patch, matching
        // JitRuleIdentity.solver_version. Only the pinned 5.5.0 proof solver is accepted.
        static bool TryParseSolverVersion(string? s, out uint packed)
        {
            packed = 0;
            if (string.IsNullOrEmpty(s)) return false;
            string[] parts = s.Split('.');
            if (parts.Length != 3) return false;
            if (!TryParseVersionPart(parts[0], 0xFFFF, out int major) ||
                !TryParseVersionPart(parts[1], 0xFF, out int minor) ||
                !TryParseVersionPart(parts[2], 0xFF, out int patch)) return false;
            packed = (uint)((major << 16) | (minor << 8) | patch);
            return true;
        }

        static bool TryParseVersionPart(string s, int max, out int value)
        {
            value = 0;
            if (s.Length == 0 || s.Length > 5) return false;
            foreach (char c in s) if (c < '0' || c > '9') return false;
            if (!int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value)) return false;
            return value <= max;
        }

        static string FormatSolver(uint v) => $"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}";

        static bool TryParseHexU64(string? s, out ulong value)
        {
            value = 0;
            if (string.IsNullOrEmpty(s) || s.Length > 16) return false;
            foreach (char c in s)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            return ulong.TryParse(s, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
        }

        static bool IsLowerSha256(string? s)
        {
            if (s == null || s.Length != 64) return false;
            foreach (char c in s)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            return true;
        }

        static bool IsZeroSha(string s)
        {
            foreach (char c in s) if (c != '0') return false;
            return true;
        }

        static AotProofVerdict Accept(AotProofState state, string detail) => new(true, state, detail);
        static AotProofVerdict Reject(string detail) => new(false, AotProofState.Rejected, detail);
    }

    internal string AotProofTag => aotLib != null ? aotLib.ProofDetail : "";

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
        nint mod = g3_aot_mod(ctx);
        // meta[3] is a bitfield: bit 0 = hasProf, bit 1 = AotState ABI 2 (64-bit RAM fields).
        bool hasProf = (meta[3] & 1u) != 0;
        bool abi2 = (meta[3] & 2u) != 0;
        NativeWalkFn? nativeWalk = null;
        NativeWalkV1Fn? nativeWalkV1 = null;
        if (NativeLibrary.TryGetExport(mod, "chrix_aot_translate_v2", out nint walk2) && walk2 != IntPtr.Zero)
            nativeWalk = Marshal.GetDelegateForFunctionPointer<NativeWalkFn>(walk2);
        if (nativeWalk == null && NativeLibrary.TryGetExport(mod, "chrix_aot_translate_v1", out nint walk1) && walk1 != IntPtr.Zero)
            nativeWalkV1 = Marshal.GetDelegateForFunctionPointer<NativeWalkV1Fn>(walk1);
        BindFrameRegistryFn? bindRegistry = null;
        if (NativeLibrary.TryGetExport(mod, "chrix_aot_bind_frame_registry_v1", out nint bindAddress) && bindAddress != IntPtr.Zero)
            bindRegistry = Marshal.GetDelegateForFunctionPointer<BindFrameRegistryFn>(bindAddress);
        // Proof tag gate: a rejected DLL is never entered; the checked C# path stays in charge.
        AotProofVerdict verdict = AotProofGate.ValidateLoaded(target, mod, meta[0], meta[1]);
        if (!verdict.Accepted)
        {
            Console.Error.WriteLine($"[aot-proof] rejected {target}: {verdict.Detail}");
            return null;
        }
        return new AotLibrary(ctx, mod, meta[0], meta[1], meta[2] != 0, hasProf, abi2, nativeWalk, nativeWalkV1, bindRegistry, verdict.State, verdict.Detail);
    }

    internal bool EnableAot(string? explicitPath = null, bool prefetch = false)
    {
        if (!OperatingSystem.IsWindows() || M.RamOrigin == IntPtr.Zero) return false;
        if (!Sse42.IsSupported || !Avx2.IsSupported || !Fma.IsSupported || !Bmi1.IsSupported || !Bmi2.IsSupported || !Aes.IsSupported || !Pclmulqdq.IsSupported)
            return false;
        if (AotLayoutMismatch() is string layoutErr)
        {
            Console.Error.WriteLine($"[aot-layout] rejected: {layoutErr}");
            return false;
        }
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
        // W4: an ABI 1 DLL packs the RAM bounds into 32-bit lanes; refuse to load it for
        // an arena larger than the 1536 MiB it can address.
        if (!lib.Abi2 && M.Ram.End > 1536UL << 20)
        {
            Console.Error.WriteLine("[aot-abi] ABI 1 DLL cannot address RAM above 1536 MiB");
            return false;
        }
        if (!lib.Attach(M.Ram))
        {
            Console.Error.WriteLine("[aot-layout] incompatible or already bound frame registry");
            return false;
        }
        if (prefetch && lib.Pages > 0) TriggerAotPrefetchAsync(lib.Handle);
        aotStatePtr = Marshal.UnsafeAddrOfPinnedArrayElement(r, 0);
        r[92] = (ulong)M.RamOrigin;
        // ABI 1 packed the bounds into 32-bit lanes (valid only while they fit); ABI 2
        // appends the full 64-bit words at r[101..103].
        r[93] = (M.Ram.First & 0xffffffffUL) | ((M.Ram.End & 0xffffffffUL) << 32);
        lastManagedSmc = 0;
        r[94] = M.RamZero & 0xffffffffUL;
        r[96] = (ulong)VcpuId << 32;
        r[AotRamFirstWord] = M.Ram.First;
        r[AotRamEndWord] = M.Ram.End;
        r[AotRamZeroWord] = M.RamZero;
        aotLib = lib;
        if (lib.SharesFrames)
        {
            M.NativeWalk = (ulong va, Access access, out ulong frame, out bool writable) =>
            {
                r[90] = M.CurrentRoot;
                r[91] = M.CurrentEpoch;
                MergeManagedSmc();
                bool result = lib.Walk(aotStatePtr, va, (uint)access, out frame, out writable);
                GC.KeepAlive(r);
                return result;
            };
        }
        else M.Ram.OnDmaInvalidateCodeFrame = lib.Invalidate;
        M.OnMarkCodeFrame = frame => lib.MarkCode(VcpuId, frame);
        M.OnInvalidateCodeFrame = lib.Invalidate;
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
        ulong entryPa = 0, entryFrame = 0; uint entryGen = 0;
        if (!fromYield)
        {
            hasEntryPa = M.TryPeekExec(rip, out entryPa);
            if (hasEntryPa)
            {
                entryFrame = entryPa & ~4095UL;
                entryGen = M.FrameGen(entryFrame);
                if (!lib.HasDynJit && isUp && IsNonAotFrame(entryFrame, entryGen, curEpoch)) { if (diagnoseStats) aotSkipNonAot++; return 0; }
                if (IsAotRejected(entryPa, entryGen)) { if (diagnoseStats) aotSkipReject++; return 0; }
            }
        }
        if (diagnoseStats) aotTryCalls++;

        var s = r; // Unified r[0..15] + AotState[16..103] in a single pinned array (zero GPR copy!)
        bool v3 = V3Active;
        uint entryMxcsr = mxcsr;
        uint loopFlags = 0u;
        // The DLL runs straight through AotState.xmm/ymmh (the pinned r[21..52]/r[53..84]
        // views), so entry only has to guarantee the shared store is authoritative:
        // either let the native loop copy it from the box, or load the interpreter state.
        {
            nint nb = nativeBox;
            if (nb != IntPtr.Zero && !xmmLoaded && !vecSynced)
                loopFlags |= 1u; // native memcpy(st->xmm, box.regs+288, 256)
            else
                EnsureXmm(false);
        }
        if (v3)
        {
            nint nb = nativeBox;
            if (nb != IntPtr.Zero && !ymmLoaded)
            {
                Xcr0 = (ulong)Marshal.ReadInt64(nb, 800);
                loopFlags |= 2u; // native memcpy(st->ymmh, box.ymmh, 256)
            }
            else EnsureYmm(false);
        }
        bool canFast = FastSyscallEnvEnabled && AllowFastSyscall && nativeBox != IntPtr.Zero &&
                       !vecDirty && !xmmDirty && !ymmDirty &&
                       !DiagnoseSyscalls && !DiagnoseAotTrace;
        if (canFast) loopFlags |= 4u;
        if (M.Ram.IsSmp) loopFlags |= 8u;
        if (NativeLoopEnabled && lib.SharesFrames && lib.HasDynJit && !DiagnoseAotTrace)
            loopFlags |= nativeBox != IntPtr.Zero ? 16u | 32u : 16u;

        s[85] = Left;
        s[86] = aotPoll;
        s[87] = 0; // steps_done
        s[90] = M.CurrentRoot;
        s[91] = M.CurrentEpoch;
        if (lib.SharesFrames && lib.Abi2) MergeManagedSmc();
        else s[94] = (M.RamZero & 0xffffffffUL) | ((ulong)(uint)M.WritesToCode << 32);
        ulong entryFlags = freshKernel ? (forceRecheck ? 2UL : 0UL) : 1UL;
        s[95] = ((v3 ? 1UL : 0UL) << 32) | entryFlags; // entry_flags (output: new_code_frame) | v3_active
        s[96] = ((ulong)VcpuId << 32);  // xmm_dirty=0 | vcpu_id
        s[AotRamFirstWord] = M.Ram.First;
        s[AotRamEndWord] = M.Ram.End;
        s[AotRamZeroWord] = M.RamZero;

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
            GC.KeepAlive(r);
            if (executionStats != null) AotManagedReturns++;
            if (lib.SharesFrames) M.SyncFrameEpochs();
            // A clean exit also leaves the shared views live. The next cold
            // instruction in this slice must not reload stale box contents.
            if ((loopFlags & 1u) != 0) xmmLoaded = true;
            if ((loopFlags & 2u) != 0) ymmLoaded = true;
            loopFlags &= ~3u;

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
                M.Context(s[90], s[91]);
                // A fast task switch can change both the timer and x87 packet.
                // The shim has already materialized the new box and vector file.
                vecSynced = false;
                sliceDeadline = (ulong)Marshal.ReadInt64(nativeBox, 88 - 120);
                pollAt = s[86];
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
            if (rc == AotExitBudget && loopOut[4] != 0)
            {
                if (entryMxcsr != mxcsr) PutMxcsr(mxcsr);
                uint vdbI = (uint)s[96];
                if ((vdbI & 1u) != 0) { xmmLoaded = true; xmmDirty = true; }
                if ((vdbI & 2u) != 0) { ymmLoaded = true; ymmDirty = true; }
                if (diag) { AotEntries = s[98]; AotFallbacks = s[99]; AotTlbWalks = s[100]; }
                outKind = Kind.Interrupt;
                return 1;
            }
            if (rc == AotExitMarkCode)
            {
                // new_code_frame is still a 32-bit lane of word 95 (the high lane is v3_active).
                ulong frame = s[95] & 0xffffffffUL;
                SetKnownAotFrame(frame);
                s[95] = ((v3 ? 1UL : 0UL) << 32) | 1UL; // bit 0 = same kernel slice (do not re-bump kernel_epoch)
                s[85] = Left;
                aotPoll = Math.Max(pollAt, minBud);
                s[86] = aotPoll;
                if (Left > aotPoll) continue;
                rc = AotExitBudget;
            }
            break;
        }

        if (entryMxcsr != mxcsr) PutMxcsr(mxcsr);
        // The DLL wrote the pinned AotState words in place; mark the shared views loaded
        // and dirty so the next flush (Store / EnsureVec) drains them to box or Packet.
        uint vecDirtyBits = (uint)s[96];
        if ((vecDirtyBits & 1u) != 0) { xmmLoaded = true; xmmDirty = true; }
        if ((vecDirtyBits & 2u) != 0) { ymmLoaded = true; ymmDirty = true; }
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
            if (M.TryPeekExec(rip, out ulong fbPa))
            {
                ulong fbf = fbPa & ~4095UL;
                bool known = IsKnownAotFrame(fbf);
                int b0 = M.Ram.ReadByteFast(fbPa);
                int b1 = ((fbPa & 4095UL) < 4095UL) ? M.Ram.ReadByteFast(fbPa + 1UL) : 0;
                int key = (known ? 0x10000 : 0) | (b0 << 8) | b1;
                aotFbOps.TryGetValue(key, out long fc); aotFbOps[key] = fc + 1;
            }
        }
        if (totalDone != 0)
        {
            if (hasEntryPa && !lib.SharesFrames) SetKnownAotFrame(entryFrame);
            if (rc == AotExitFallback && M.TryPeekExec(rip, out ulong endPa))
            {
                ulong ef = endPa & ~4095UL;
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
            else if (M.TryPeekExec(rip, out ulong missPa) || (isUp && M.TryTranslateExec(rip, out missPa)))
            {
                M.Faulted = false;
                ulong mf = missPa & ~4095UL;
                uint mg = M.FrameGen(mf);
                if (!lib.HasDynJit && isUp && !IsKnownAotFrame(mf)) MarkNonAotFrame(mf, mg, curEpoch);
                else MarkAotRejected(missPa, mg);
            }
        }
        if (rc == AotExitSmc)
        {
            if (!lib.SharesFrames) M.NotifySmcFromAot(s[88]);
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
