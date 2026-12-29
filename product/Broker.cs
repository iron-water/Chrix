// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Chrix.Devices;
using Chrix.Audio;
namespace Chrix.Product;

internal sealed record BootPlan(
    string Runtime,
    string Initrd,
    string Digest,
    string Cmdline,
    uint Ram,
    string Mode,
    string? Lower,
    string? LowerHash,
    string? Upper,
    string? Share,
    bool ShareWrite,
    bool Network,
    string[] Forwards,
    int Timeout,
    string Arch = "arm64",
    bool Observe = false,
    string? InstanceId = null,
    string? RangeManifest = null,
    string? RangeUrl = null,
    string[]? AllowHostCmds = null,
    bool AllowShm = false,
    uint Cpus = 1,
    string? KernelPath = null,
    string? KernelSha256 = null,
    bool AdminOptIn = false,
    bool LargePages = false,
    string? CpuAffinity = null,
    string? Priority = null,
    uint CpuRateCapPct = 0,
    bool FastNetwork = false,
    bool AdminFirewall = false,
    string? EtwDir = null,
    string? SharedAotName = null,
    bool GcLargePages = false,
    bool WinTun = false,
    bool UnsafeDiskCache = false,
    bool AllowNonLoopbackForward = false,
    EgressPolicyOptions? EgressPolicy = null,
    ComputeBridgeOptions? ComputeBridge = null,
    bool Headless = false,
    Action<long, long, long, bool>? OnRangeStats = null,
    LiveBoot? Live = null,
    LiveResources? HostResources = null,
    bool ManagedPorts = false,
    WaylandRuntime? Wayland = null,
    AudioRuntime? Audio = null,
    VirglRuntime? Virgl = null,
    LiveForkTransfer.Banks? ForkBanks = null);

internal static class Broker
{
    [StructLayout(LayoutKind.Sequential)]
    struct ChrixLaunchOpts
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

    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes
    {
        internal int Length;
        internal nint SecurityDescriptor;
        internal int InheritHandle;
    }

    [DllImport("chrix-job", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern nint chrix_launch_owned_ex(in Guid session, SafeProcessHandle guardian, nuint ownerJob, string arguments, uint ram, uint machine, nint input, nint output, nint requests, nint responses, in ChrixLaunchOpts opts);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_query_worker_metrics_ex(nint session, out ulong affinityOut, out uint priorityOut, out uint elevatedOut, out uint pidOut, out uint ioPrioOut, out uint wsBoostOut);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern uint chrix_wait(nint session, uint milliseconds, out uint code);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_bind_data(nint session, [In] ulong[] broker3, [Out] ulong[] child3);

    static ulong[]? BindData(nint job, ResourceRing ring)
    {
        ulong[] child = new ulong[3];
        try { return chrix_bind_data(job, ring.Handles, child) == 1 ? child : null; }
        catch (EntryPointNotFoundException) { return null; }
    }

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern void chrix_close(nint session);
    [DllImport("chrix-job", ExactSpelling = true)]
    static extern nint chrix_live_warm_attach(nint waitHandle, uint workerPid);
    [DllImport("chrix-job", ExactSpelling = true)]
    static extern void chrix_live_warm_detach(nint job);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern uint WaitForSingleObject(nint handle, uint milliseconds);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetExitCodeProcess(nint process, out uint exitCode);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool CloseHandle(nint handle);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileMappingW(nint file, ref SecurityAttributes sa, uint protect, uint maxHigh, uint maxLow, string? name);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nuint GetLargePageMinimum();

    static bool VerifyImmutableDigest(string path, Stream openedStream, string expectedSha256, out bool fastHit)
    {
        fastHit = false;
        bool? svc = SharedCacheService.TryFastVerifyFile(path, expectedSha256, openedFile: openedStream as FileStream);
        if (svc.HasValue)
        {
            fastHit = svc.Value;
            return svc.Value;
        }
        openedStream.Position = 0;
        if (openedStream is FileStream fs)
            return DiskCopy.SparseSha256(fs).Equals(expectedSha256, StringComparison.OrdinalIgnoreCase);
        return Convert.ToHexString(SHA256.HashData(openedStream)).Equals(expectedSha256, StringComparison.OrdinalIgnoreCase);
    }

    static FileStream OpenUpper(string path, bool playing, FileStream? forkDisk, CancellationToken cancel)
    {
        const int SharingViolation = unchecked((int)0x80070020); // HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION)
        ReadOnlySpan<int> backoffMs = [10, 20, 40, 80, 100]; // Five retries, at most 250 ms of requested waits.
        long deadline = 0;
        for (int retry = 0; ; retry++)
        {
            // Recheck the grant after each wait. Neither validation nor replay/fork opens are retried.
            if (Path.GetFileName(path) != "overlay.ext4" || File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("not an owned upper disk");
            if (forkDisk != null) return forkDisk;
            if (playing) return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);

            try { return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException ex) when (ex.HResult == SharingViolation && retry < backoffMs.Length)
            {
                long now = Environment.TickCount64;
                if (retry == 0) deadline = now + 250;
                if (now >= deadline) throw;
                int delay = (int)Math.Min(backoffMs[retry], deadline - now);
                Console.Error.WriteLine($"[broker-upper] win32=32 retry={retry + 1} delayMs={delay}");
                if (cancel.WaitHandle.WaitOne(delay)) cancel.ThrowIfCancellationRequested();
            }
        }
    }

    static SafeFileHandle? TryCreateLargePageSection(uint ramMiB)
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (!HostCapabilities.TryEnablePrivilege("SeLockMemoryPrivilege")) return null;
        ulong lpMin = (ulong)GetLargePageMinimum();
        if (lpMin < 4096) return null;
        // The section is created on demand and its length is a 64-bit byte count: 8192 MiB is
        // 0x2_0000_0000, which no 32-bit size can carry. Split the aligned length into its high
        // and low 32-bit halves and pass both to CreateFileMappingW; handing over only a
        // truncated low half would ask for a 0-byte (or wrapped) pagefile section.
        ulong rawBytes = (ulong)ramMiB << 20;
        if (rawBytes == 0 || rawBytes > (1UL << 42)) return null;
        ulong aligned = (rawBytes + lpMin - 1UL) & ~(lpMin - 1UL);
        if (aligned < rawBytes) return null; // rounding overflow
        uint sizeHigh = (uint)(aligned >> 32), sizeLow = (uint)aligned;
        if (sizeHigh == 0 && sizeLow == 0) return null;
        var sa = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = 0, InheritHandle = 1 };
        const uint pageReadWrite = 0x04;
        const uint secCommit = 0x08000000;
        const uint secLargePages = 0x80000000;
        var h = CreateFileMappingW(-1, ref sa, pageReadWrite | secCommit | secLargePages, sizeHigh, sizeLow, null);
        if (h.IsInvalid) { h.Dispose(); return null; }
        return h;
    }

    internal static int Run(BootPlan p, Stream input, Stream output, Control? control = null, CancellationToken cancel = default, ReplaySession? replay = null)
    {
        // The first managed instruction is after any JIT of Run. Compare this
        // start tick with transferClaim's end tick to separate the call gap.
        var forkTiming = p.ForkBanks == null ? null : LiveTiming.Start("brokerRun");
        // Explicit RAM ceiling is architecture-specific: amd64 may ask for up to 8 GiB, arm64 stays at 1536 MiB.
        int maxRamMiB = Admission.MaxGuestRamMiBFor(p.Arch);
        if (p.Mode is not ("interp" or "jit") || p.Ram < Admission.MinGuestRamMiB || p.Ram > maxRamMiB || p.Cpus is < 1 or > 8 || p.Timeout is < 1 or > 86400 || p.Cmdline.Length > 450 || p.Cmdline.Any(c => c < ' ' || c > '~' || c == '"' || c == '\\') || p.Digest.Length != 64)
            throw new ArgumentException("invalid launch parameters");
        if (!p.Network && p.EgressPolicy != null)
            throw new ArgumentException("contradictory resource grants: offline environment cannot enable egress policy");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("requires Windows x64");

        var (brokerElevated, _) = HostCapabilities.QueryElevation();
        // Scheduling policy can be switched off. Token filtering must always
        // reflect the actual parent token, including in the control group.
        bool userMode = Environment.GetEnvironmentVariable("CHRIX_USER_MODE") == "1";
        bool accelerated = brokerElevated && !userMode;

        forkTiming?.Step("entry");
        var sched = AdminScheduler.Resolve(p.CpuAffinity, p.Priority, p.CpuRateCapPct, p.AdminOptIn, p.Cpus);
        if (sched.Degraded)
            Console.Error.WriteLine($"[scheduler] degraded priority={sched.PriorityName} reason={sched.DegradedReason}");

        forkTiming?.Step("scheduler");
        string? sharedAotPath = null;
        if (p.Arch == "amd64")
        {
            if (!string.IsNullOrWhiteSpace(p.SharedAotName))
                sharedAotPath = SharedCacheService.TryResolveReadOnlyArtifact("aot", p.SharedAotName, "amd64");
            else if (!File.Exists(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(p.Runtime)) ?? p.Runtime, "x64", "chrix-aot.dll")))
                sharedAotPath = SharedCacheService.TryResolveReadOnlyArtifact("aot", "default", "amd64");
        }

        uint machine = p.Arch switch { "arm64" => 183u, "amd64" => 62u, _ => throw new ArgumentException("unsupported guest ISA / CPU mode") };
        bool demandPaged = p.Ram > Admission.MaxGuestRamMiB;
        forkTiming?.Step("aotResolve");
        using var admission = Admission.Take(p.Ram, demandPaged);
        forkTiming?.Step("admission");
        bool fastVerifyAny = false;
        using var init = File.OpenRead(p.Initrd);
        if (!VerifyImmutableDigest(p.Initrd, init, p.Digest, out bool initFast))
            throw new InvalidDataException("initramfs digest mismatch");
        fastVerifyAny |= initFast;
        init.Position = 0;
        forkTiming?.Step("initVerify");

        if (p.KernelPath != null)
        {
            if (p.KernelSha256 == null || p.KernelSha256.Length != 64)
                throw new InvalidDataException("staged kernel digest mismatch");
            using var kf = File.OpenRead(p.KernelPath);
            if (!VerifyImmutableDigest(p.KernelPath, kf, p.KernelSha256, out bool kFast))
                throw new InvalidDataException("staged kernel digest mismatch");
            fastVerifyAny |= kFast;
        }

        // Optional Broker-owned 2 MiB large-page section: Worker gets ONLY this anonymous RAM handle, zero SeLockMemoryPrivilege.
        // CHRIX_NO_LARGE_PAGES=1 forces the 4 KiB control group for P3.1 A/B measurement on a host that already holds the privilege.
        bool force4k = string.Equals(Environment.GetEnvironmentVariable("CHRIX_NO_LARGE_PAGES"), "1", StringComparison.Ordinal);
        bool hasLpPriv = HostCapabilities.HasPrivilege("SeLockMemoryPrivilege");
        bool wantLargePages = p.Live == null && replay == null && !force4k && !userMode &&
            (p.LargePages || hasLpPriv) && (!demandPaged || Admission.CanLockRam(p.Ram));
        using var ramSection = wantLargePages ? TryCreateLargePageSection(p.Ram) : null;
        bool largePageBacked = ramSection != null;
        if (force4k)
            Console.Error.WriteLine("[memory] CHRIX_NO_LARGE_PAGES=1: forcing 4 KiB RAM backing (P3.1 control group)");
        else if (p.LargePages && !largePageBacked)
            Console.Error.WriteLine($"[memory] large-pages requested but the 2 MiB section was not created (SeLockMemoryPrivilege={hasLpPriv}); falling back to 4 KiB pages (Tier 0 baseline)");

        bool hasPrioPriv = !userMode && HostCapabilities.TryEnablePrivilege("SeIncreaseBasePriorityPrivilege");
        bool boostWs = !userMode && (HostCapabilities.TryEnablePrivilege("SeIncreaseWorkingSetPrivilege") || hasLpPriv || brokerElevated);
        // Zero-capability AppContainer Workers cannot reserve .NET 11 CoreCLR GC regions with MEM_LARGE_PAGES
        // (CoreCLR aborts startup with 0x8007000E even when the non-elevated Broker holds SeLockMemoryPrivilege
        // and VirtualAlloc(512 MiB, MEM_LARGE_PAGES) succeeds outside AppContainer). Keep guest RAM on the
        // Broker-owned 2 MiB SEC_LARGE_PAGES section and fall back gracefully to 4 KiB GC pages.
        bool gcLargePages = false;
        if (p.GcLargePages)
            Console.Error.WriteLine("[memory] gc-large-pages skipped (zero-capability AppContainer Worker cannot reserve .NET 11 GC regions with MEM_LARGE_PAGES; falling back to 4 KiB GC pages while guest RAM keeps Broker 2 MiB section if available)");

        uint launchFlags =
            (brokerElevated ? 1u : 0u)
            | sched.LaunchFlags
            | (gcLargePages ? 2u : 0u)
            | (hasPrioPriv ? 4u : 0u)
            | (boostWs ? 8u : 0u)
            | (p.Cpus << 8); // trusted topology for the cold-launch jitcache key

        forkTiming?.Step("launchPolicy");
        string? stageRoot = SharedCacheService.ResolveConfiguredStageRoot();
        string pipeName = SharedCacheService.WarmPipeName;
        bool liveChild = p.ForkBanks != null && accelerated;
        bool warmPipeUp = !userMode && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CHRIX_JITCACHE_DIR")) &&
                          (p.Live == null || liveChild) && replay == null && p.KernelPath == null && !gcLargePages &&
            !string.Equals(Environment.GetEnvironmentVariable("CHRIX_NO_WARM_POOL"), "1", StringComparison.Ordinal) &&
            HostCapabilities.IsNamedPipeReachable(pipeName);
        forkTiming?.Step("sharedService");

        // On cold launch with verified initrd/kernel, overlap RuntimeOwner staging with lower/upper disk verification.
        // RuntimeOwner still completes BEFORE chrix-net.exe or any inheritable pipes are created, and is cleanly
        // retired in finally if disk validation throws.
        Task<RuntimeOwner>? coldOwnerTask = (!warmPipeUp && (p.Lower != null || p.Upper != null || p.Share != null))
            ? Task.Run(() => RuntimeOwner.Start(p.Runtime, p.Initrd, machine, p.InstanceId, p.KernelPath, sharedAotPath, brokerElevated, zeroCopyInitrd: true, standbyStage: false, stageRoot: stageRoot))
            : null;

        IBlock? roBlock = null; RangeBlock? rangeBlock = null;
        FileStream? roLowerStream = null;
        Task<bool>? lowerVerifyTask = null;
        try
        {
            if (p.RangeManifest != null && p.RangeUrl != null)
            {
                string cacheDir = Path.Combine(Workspace.Home, ".range-cache-v1", "adhoc-" + Program.Hash(p.RangeManifest)[..16]);
                rangeBlock = RangeImageStore.OpenBlockFromManifest(p.RangeManifest, p.RangeUrl, cacheDir); roBlock = rangeBlock;
            }
            else if (p.Lower != null && p.Lower.StartsWith("range:", StringComparison.Ordinal))
            {
                rangeBlock = RangeImageStore.OpenBlock(p.Lower[6..]); roBlock = rangeBlock;
            }
            else if (p.Lower != null)
            {
                if (p.LowerHash == null) throw new InvalidDataException("root image digest mismatch");
                roLowerStream = new FileStream(p.Lower, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                string lowerPath = p.Lower, lowerHash = p.LowerHash;
                FileStream roRef = roLowerStream;
                lowerVerifyTask = Task.Run(() =>
                {
                    if (!VerifyImmutableDigest(lowerPath, roRef, lowerHash, out bool lowerFast))
                        throw new InvalidDataException("root image digest mismatch");
                    return lowerFast;
                });
            }

            forkTiming?.Step("lowerOpen"); // Verification may still be running in parallel.
            if (p.ForkBanks != null && (p.Upper == null || p.Live?.Origin?.Fork != true || replay != null))
                throw new InvalidDataException("unexpected live fork disk grant");
            using var rw = p.Upper == null ? null : OpenUpper(p.Upper, replay?.Playing == true, p.ForkBanks?.Disk, cancel);
            if (rw != null)
            {
                Span<byte> sb = stackalloc byte[136]; rw.Position = 1024; rw.ReadExactly(sb);
                if (rw.Length % 512 != 0 || sb[56] != 0x53 || sb[57] != 0xef || !sb.Slice(120, 12).SequenceEqual("chrix-g1-rw\0"u8))
                    throw new InvalidDataException("not a Chrix ext4 upper");
                rw.Position = 0;
            }
            var rwBlock = rw == null ? null : new FileBlock(rw, false, durable: !p.UnsafeDiskCache);

            replay?.CheckBoot(p, rw ?? throw new IOException("replay overlay required"));
            var host = p.HostResources;
            if (p.Live != null && (host != p.Live.Resources || control == null)) throw new InvalidDataException("live resource owner missing");
            forkTiming?.Step("upper");
            // Construct LiveSession BEFORE awaiting RuntimeOwner/lowerVerifyTask so bank verification
            // (overlay.ext4, ram.bin, kernel.bin) overlaps 100% with AppContainer staging and squashfs hashing.
            using var live = p.Live == null ? null : new LiveSession(p, p.Live, rw ?? throw new IOException("live overlay required"), rwBlock == null ? null : () => rwBlock.WriteSeq);
            forkTiming?.Step("liveConstructed");
            forkTiming?.Dispose();
            if (lowerVerifyTask != null)
            {
                bool lowerFast = lowerVerifyTask.GetAwaiter().GetResult();
                lowerVerifyTask = null;
                fastVerifyAny |= lowerFast;
                roBlock = new FileBlock(roLowerStream!, true);
                roLowerStream = null;
            }
            using var share = p.Share == null ? null : new NinePShare(p.Share, p.ShareWrite);
            if (host?.Share is { } registered)
            {
                var binding = registered.Reference;
                if (control == null || share == null || p.Share != registered.HostPath || p.ShareWrite != (binding.Mode == "rw"))
                    throw new InvalidDataException("registered 9P service does not match the launch plan");
                share.ValidateGrantRoot(binding.RootIdentity.VolumeSerial, binding.RootIdentity.FileId);
                if (host.Restore is { } saved)
                {
                    var state = saved.Record.Metadata?.Shares.Single() ?? throw new InvalidDataException("missing live share state");
                    var old = LiveMetadata.ShareRef(state);
                    share.RestoreLive(state, old.GrantRef, old.Slot, old.MountTag, old.GuestPath);
                }
                host.ShareServer = share;
            }

            // The launch plan fixes the worker resource session for a Wayland grant so op 25 and
            // the presentation identity name the same worker generation; every other launch
            // keeps the per-run random epoch.
            Guid epoch = p.Wayland?.Session ?? p.Audio?.Session ?? Guid.NewGuid();
            // Replay and live disk freezing require a single serial order across control
            // and I/O. They retain the original pipe, as do boots without bulk devices.
            using var dataRing = replay == null && live == null && (roBlock != null || rwBlock != null ||
                share != null || p.Wayland != null || p.FastNetwork) ? ResourceRing.TryCreate() : null;
            using var workerNetWake = p.Network ? new EventWaitHandle(false, EventResetMode.AutoReset) : null;
            nint workerNetWakeHandle = workerNetWake != null ? workerNetWake.SafeWaitHandle.DangerousGetHandle() : 0;
            // Try claiming a pre-warmed single-use zero-capability AppContainer standby worker first
            // using NON-inheritable pipes (DuplicateHandle does not require inheritance). If unavailable,
            // fall through to cold launch where RuntimeOwner starts BEFORE inheritable pipes are created
            // so the guardian never inherits the worker's pipe ends.
            AnonymousPipeServerStream? warmCin = null, warmCout = null, warmReq = null, warmRsp = null;
            WarmClaimResult? warmClaim = null;
            if (warmPipeUp)
            {
                warmCin = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
                warmCout = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None);
                warmReq = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None, 1024 * 1024);
                warmRsp = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None, 1024 * 1024);
                System.IO.MemoryMappedFiles.MemoryMappedFile? initMmf = null;
                nint initSecHandle = 0;
                uint initSecSize = 0;
                try
                {
                    if (init.Length > 0 && init.Length <= Math.Min((long)p.Ram << 19, 0xFFFFFFFFL))
                    {
                        initMmf = System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(
                            init, null, 0, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: true);
                        initSecHandle = initMmf.SafeMemoryMappedFileHandle.DangerousGetHandle();
                        initSecSize = (uint)init.Length;
                    }
                    warmClaim = SharedCacheService.TryClaimWarmWorker(
                        p.Runtime, sharedAotPath, machine, p.Ram,
                        p.Digest, p.Cmdline, p.Mode, epoch.ToString("N"),
                        warmCin.ClientSafePipeHandle.DangerousGetHandle(),
                        warmCout.ClientSafePipeHandle.DangerousGetHandle(),
                        warmReq.ClientSafePipeHandle.DangerousGetHandle(),
                        warmRsp.ClientSafePipeHandle.DangerousGetHandle(),
                        init.SafeFileHandle.DangerousGetHandle(),
                        ramSection != null ? ramSection.DangerousGetHandle() : 0,
                        sched.AffinityMask, sched.PriorityClass, sched.CpuRateCapPct, sched.IoPriority, sched.MemPriority, launchFlags, pipeName, workerNetWakeHandle,
                        initSecHandle, initSecSize, liveChild: liveChild, dataHandles: dataRing?.Handles);
                }
                finally
                {
                    initMmf?.Dispose();
                }
                if (warmClaim == null)
                {
                    warmCin.Dispose(); warmCout.Dispose(); warmReq.Dispose(); warmRsp.Dispose();
                    warmCin = warmCout = warmReq = warmRsp = null;
                }
            }

            // On cold launch, ensure RuntimeOwner completes BEFORE spawning chrix-net.exe and BEFORE creating inheritable
            // pipes so broker + helper + worker share the guardian's lifetime Job without leaking pipe ends.
            RuntimeOwner? adoptedOwner = null;
            if (warmClaim == null)
            {
                if (coldOwnerTask != null)
                {
                    var t = coldOwnerTask;
                    coldOwnerTask = null;
                    adoptedOwner = t.GetAwaiter().GetResult();
                }
                else
                {
                    adoptedOwner = RuntimeOwner.Start(p.Runtime, p.Initrd, machine, p.InstanceId, p.KernelPath, sharedAotPath, brokerElevated, zeroCopyInitrd: true, standbyStage: false, stageRoot: stageRoot);
                }
            }
            using var owner = adoptedOwner;

            string netExe = Path.Combine(p.Runtime, "chrix-net.exe");
            Guid netSessionId = owner?.Id ?? Guid.NewGuid();
            Task? rpc = null, reader = null; uint exit = 255;
            bool warmEnteredWait = false;
            string retireReason = "normal-exit";
            int revokedCount = 0;
            string? lastRevokedKind = null;
            object revokeLock = new();
            try
            {
                using var autoTunnel = AdminNetworkScope.TryPinDefaultWinTun(p, accelerated);
                string? winTunDll = autoTunnel?.Name;
                if (p.Network && p.WinTun)
                {
                    winTunDll = AdminNetworkScope.RequireSignedWinTun(p.AdminOptIn);
                }
                using var secretProxy = (p.Network && p.EgressPolicy != null) ? SecretEgressProxy.Start(p.EgressPolicy) : null;
                if (winTunDll != null && secretProxy != null && secretProxy.BlockDirectEgress)
                    throw new ArgumentException("--egress-block-direct cannot be combined with --net-wintun");
                bool managedPorts = p.Network && (p.ManagedPorts || p.Live != null) && host != null &&
                    winTunDll == null && !p.AdminFirewall && !p.AllowNonLoopbackForward;
                if (p.Live != null && p.Network && !managedPorts) throw new InvalidDataException("live network requires managed Slirp listeners");
                if (host?.Grants.Egress != null && (secretProxy == null || !secretProxy.BlockDirectEgress))
                    throw new InvalidDataException("strict egress cannot be enforced by this boot");
                var savedPorts = host?.Restore;
                LivePortCheckpoint[]? restorePorts = savedPorts == null ? null : savedPorts.Origin.Fork ? [] : savedPorts.Record.Metadata?.Ports ?? [];
                using var ports = managedPorts ? new LivePorts(p.Forwards, restorePorts,
                    savedPorts?.Origin.AllocateOnConflict == true && !savedPorts.Origin.Fork,
                    binding => !host!.NetworkRevoked && binding.HostPort >= 1024 &&
                               System.Net.IPAddress.TryParse(binding.HostAddress, out var ip) && System.Net.IPAddress.IsLoopback(ip),
                    isolated: host?.Machine.DockerIsolated != null) : null;
                bool fastNet = p.Network && (p.FastNetwork || winTunDll != null || !userMode);
                Action? onNetRxReady = workerNetWake != null ? () => { try { workerNetWake.Set(); } catch (ObjectDisposedException) { } } : null;
                var network = AdminNetworkScope.Start(p, netSessionId, netExe, ports, winTunDll, fastNet, onNetRxReady,
                    secretProxy?.Port ?? 0, secretProxy?.BlockDirectEgress ?? false);
                using var adminFw = network.Scope;
                using var net = network.Backend;
                // The helper reserves and commits the real listeners. No bind/close probe.
                ports?.Start(net?.ProcessId);

                using var hostCmd = p.AllowHostCmds != null ? new HostCommandBroker() : null;
                if (hostCmd != null) foreach (var spec in p.AllowHostCmds!) hostCmd.RegisterSpec(spec);
                bool needShm = p.AllowShm || (p.ComputeBridge != null && p.ComputeBridge.EnableShm);
                using var shm = needShm ? new ShmStore() : null;
                using var computeBridge = p.ComputeBridge != null ? new HostComputeBridge(p.ComputeBridge, shm) : null;
                var telemetry = control?.BeginRun(replay == null && host != null && p.Arch == "amd64" &&
                    Telemetry.HasKernel(p.Runtime, p.KernelPath) && Telemetry.HasShim(p.Runtime) ? host.Machine : null,
                    p.Cpus, replay == null && p.Arch == "amd64" && Telemetry.HasKernel(p.Runtime, p.KernelPath, requireTaskControl: true));
                using var engine = p.Live != null && p.HostResources?.Machine.DockerEngine != null ? new EngineRun(p.HostResources, ports ?? throw new InvalidDataException("Docker Engine requires managed ports"), control ?? throw new InvalidDataException("Docker Engine requires control"), cancel) : null;
                if (engine != null) control!.Engine = engine;
                using var isolatedShares = host?.Machine.DockerIsolated != null
                    ? new IsolatedShareRun(host.Machine, control ?? throw new InvalidDataException("Isolated Docker requires control"), cancel) : null;
                using var etw = !string.IsNullOrWhiteSpace(p.EtwDir) ? AdminEtwSession.Start(p.EtwDir, p.InstanceId ?? netSessionId.ToString("N")[..8]) : null;

                using var cin = warmCin ?? new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
                using var cout = warmCout ?? new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
                using var req = warmReq ?? new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable, 1024 * 1024);
                using var rsp = warmRsp ?? new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable, 1024 * 1024);
                warmCin = warmCout = warmReq = warmRsp = null;

                var wayland = p.Wayland;
                var audio = p.Audio;
                var virgl = replay == null ? p.Virgl : null;
                using var diskRing = replay == null && (roBlock is FileBlock || rwBlock != null) &&
                    Environment.GetEnvironmentVariable("CHRIX_NO_IORING") != "1" ? IoRingDisk.TryCreate() : null;
                var session = new ResourceSession(roBlock, rwBlock, share, epoch, control != null ? control.Service : b => b.AsSpan().SequenceEqual("G3-CONTROL-PING"u8) ? b : "DENY"u8.ToArray(), net, hostCmd != null ? hostCmd.DispatchGuest : null, shm != null ? b => shm.Handle(b, fromGuest: true) : null, p.Cpus, computeBridge != null ? computeBridge.DispatchGuest : null, live == null ? null : live.Service, engine == null ? null : engine.ServeRelay, engine != null ? engine.ServeShare : isolatedShares == null ? null : isolatedShares.Serve, wayland == null ? null : wayland.Dispatch, audio == null ? null : audio.Dispatch, telemetry == null ? null : telemetry.Worker, replay == null ? null : replay.Worker, virgl == null ? null : virgl.Dispatch) { DiskRing = diskRing };
                if (hostCmd != null) session.OnRevokeHostCmd = hostCmd.RevokeAll;
                if (shm != null) session.OnRevokeShm = shm.Revoke;
                if (computeBridge != null) session.OnRevokeCompute = computeBridge.Revoke;
                if (control != null)
                {
                    control.Revoke = kind =>
                    {
                        if (kind == "wayland") { control.ConfigureWayland(false, false); return; }
                        if (kind == "audio") { control.ConfigureAudio(false, false); return; }
                        host?.Gate.Wait();
                        try
                        {
                            Interlocked.Increment(ref revokedCount);
                            lock (revokeLock) lastRevokedKind = kind;
                            bool stopNet = kind == "network" || kind == "egress" && host?.Grants.Egress != null;
                            if (stopNet)
                            {
                                if (host != null) host.NetworkRevoked = true;
                                engine?.Retire();
                                session.Revoke("network");
                                ports?.Dispose(); secretProxy?.Revoke(); adminFw?.Dispose();
                            }
                            else if (kind == "egress") secretProxy?.Revoke();
                            else session.Revoke(kind);
                            if (kind == "shm" && host?.Grants.Compute is { EnableShm: true }) session.Revoke("compute");
                            if (kind == "compute" && shm != null && host?.Grants.Compute == null) session.Revoke("shm");
                            if (stopNet && host != null) Workspace.DisableManagedNetwork(host.Machine);
                            host?.RetireGrant(kind);
                        }
                        catch { if (host != null) host.CanCapture = false; throw; }
                        finally { host?.Gate.Release(); }
                    };
                    Volatile.Write(ref control.Virgl, virgl);
                    Volatile.Write(ref control.Wayland, wayland);
                    Volatile.Write(ref control.Audio, audio);
                    control.Resize = session.Resize; control.HostCmd = hostCmd; control.Shm = shm;
                    control.EgressStatus = secretProxy != null ? secretProxy.StatusJsonBytes : null;
                    control.ComputeStatus = computeBridge != null ? computeBridge.StatusJsonBytes : null;
                }
                if (control != null && p.Observe)
                {
                    string obsKernelPath = p.KernelPath ?? (p.Arch == "amd64"
                        ? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(p.Runtime)) ?? p.Runtime, "x64", "chrix-kernel.dll")
                        : Path.Combine(p.Runtime, "chrix-kernel.dll"));
                    if (!File.Exists(obsKernelPath)) obsKernelPath = Path.Combine(p.Runtime, "chrix-kernel.dll");
                    string kernel = p.KernelSha256 ?? Program.Hash(obsKernelPath);
                    byte[]? sample = null; session.Observe = z => Volatile.Write(ref sample, z);
                    control.Observation = () => { var z = Volatile.Read(ref sample); return session.Observe == null || z == null ? null : System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { kernelSha256 = kernel, executionExits = BinaryPrimitives.ReadUInt64LittleEndian(z), syscalls = BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(8)), pageFaults = BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(16)) }); };
                }

                nint job = 0;
                ulong appliedAff = 0; uint appliedPrio = 0, workerElev = 0, workerPid = 0, appliedIoPrio = 0, wsBoosted = 0;
                if (warmClaim != null)
                {
                    appliedAff = warmClaim.AppliedAffinity;
                    appliedPrio = warmClaim.AppliedPriority;
                    workerElev = warmClaim.WorkerElevated;
                    workerPid = warmClaim.WorkerPid;
                    appliedIoPrio = warmClaim.AppliedIoPriority;
                    wsBoosted = warmClaim.WorkingSetBoosted;
                    if (liveChild)
                    {
                        job = chrix_live_warm_attach(warmClaim.WorkerWaitHandle, workerPid);
                        if (job == 0) throw new IOException("live standby identity mismatch");
                    }
                    ramSection?.Dispose();
                }
                else
                {
                    // A per-boot cache, disk or share can force a cold launch.
                    // Carry the already verified initrd object, including when
                    // the original name is private to the CLI file grant.
                    using var coldInit = init.Length > 0 && init.Length <= Math.Min((long)p.Ram << 19, uint.MaxValue)
                        ? System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(init, null, 0,
                            System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read, HandleInheritability.Inheritable, leaveOpen: true)
                        : null;
                    var launchOpts = new ChrixLaunchOpts
                    {
                        Size = (uint)Marshal.SizeOf<ChrixLaunchOpts>(),
                        InitrdSection = coldInit?.SafeMemoryMappedFileHandle.DangerousGetHandle() ?? 0,
                        InitrdSize = coldInit == null ? 0 : (uint)init.Length,
                        Flags = launchFlags,
                        RamSection = ramSection != null ? ramSection.DangerousGetHandle() : 0,
                        AffinityMask = sched.AffinityMask,
                        PriorityClass = sched.PriorityClass,
                        CpuRateCapPct = sched.CpuRateCapPct,
                        IoPriority = sched.IoPriority,
                        MemPriority = sched.MemPriority,
                        NetWakeEvent = workerNetWakeHandle
                    };
                    string args = $"{p.Digest} \"{p.Cmdline}\" {p.Ram} {p.Mode} {epoch:N} {machine}";
                    job = chrix_launch_owned_ex(owner!.Id, owner.Guardian, owner.RemoteJob, args, p.Ram, machine, cin.ClientSafePipeHandle.DangerousGetHandle(), cout.ClientSafePipeHandle.DangerousGetHandle(), req.ClientSafePipeHandle.DangerousGetHandle(), rsp.ClientSafePipeHandle.DangerousGetHandle(), in launchOpts);
                    if (job == 0) throw new IOException("isolated worker launch refused");
                    // Release broker copy of large-page section handle immediately; worker holds its inherited mapping.
                    ramSection?.Dispose();
                    chrix_query_worker_metrics_ex(job, out appliedAff, out appliedPrio, out workerElev, out workerPid, out appliedIoPrio, out wsBoosted);
                }

                warmEnteredWait = true;
                using var shareStop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                Task? mountCheck = null;
                try
                {
                    if (dataRing != null && (warmClaim == null ? BindData(job, dataRing) : warmClaim.DataHandles) is { } remote)
                        session.OfferRing(dataRing, remote);
                    if (live != null) { live.Attach(job, workerPid, warmClaim != null); Volatile.Write(ref control!.Live, live); }
                    if (host != null)
                    {
                        host.Gate.Wait();
                        try { host.Ports = ports; host.Engine = engine; host.IsolatedShares = isolatedShares; }
                        finally { host.Gate.Release(); }
                    }
                    cin.DisposeLocalCopyOfClientHandle(); cout.DisposeLocalCopyOfClientHandle(); req.DisposeLocalCopyOfClientHandle(); rsp.DisposeLocalCopyOfClientHandle();
                    // Dedicated AboveNormal RPC thread keeps block/9P/net dispatch responsive under 4-vCPU load.
                    var rpcDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    rpc = rpcDone.Task;
                    new Thread(() =>
                    {
                        try { session.Serve(req, rsp); rpcDone.TrySetResult(); }
                        catch (Exception ex) { rpcDone.TrySetException(ex); }
                        finally { telemetry?.WorkerLost(); }
                    })
                    { Name = "chrix-broker-rpc", IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
                    reader = Task.Run(() => cout.CopyTo(output));
                    if (host?.Share != null) mountCheck = control!.AwaitShare(shareStop.Token);
                    if (engine != null) engine.Attach();
                    bool keys = !p.Headless && !Console.IsInputRedirected; bool old = false;
                    if (keys) { old = Console.TreatControlCAsInput; Console.TreatControlCAsInput = true; }
                    try
                    {
                        if (!keys) _ = Task.Run(async () => { try { await input.CopyToAsync(cin); cin.Close(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { } });
                        long deadline = Environment.TickCount64 + p.Timeout * 1000L;
                        var pending = host?.Pending;
                        for (; ; )
                        {
                            // If the publisher crashed, a hidden child must not retain live listeners/grants.
                            if (pending != null && DateTime.UtcNow >= pending.PublishByUtc)
                            {
                                if (Workspace.PendingLive(Workspace.ExistingDir(host!.Machine.Name)) != null)
                                    throw new IOException("unpublished live restore expired");
                                pending = null;
                            }
                            if (cancel.IsCancellationRequested) { retireReason = "cancelled"; cancel.ThrowIfCancellationRequested(); }
                            if (rpc.IsFaulted) { retireReason = "worker-error"; rpc.GetAwaiter().GetResult(); }
                            session.CheckRing();
                            if (reader.IsFaulted) { retireReason = "worker-error"; reader.GetAwaiter().GetResult(); }
                            if (mountCheck is { IsCompleted: true }) { mountCheck.GetAwaiter().GetResult(); mountCheck = null; }
                            if (keys)
                            {
                                if (!Console.IsOutputRedirected) session.Resize(Math.Clamp(Console.WindowWidth, 1, 1024), Math.Clamp(Console.WindowHeight, 1, 1024));
                                while (Console.KeyAvailable)
                                {
                                    var k = Console.ReadKey(true);
                                    string text = k.Key switch { ConsoleKey.Enter => "\r", ConsoleKey.Backspace => "\x7f", ConsoleKey.UpArrow => "\x1b[A", ConsoleKey.DownArrow => "\x1b[B", ConsoleKey.RightArrow => "\x1b[C", ConsoleKey.LeftArrow => "\x1b[D", _ => k.KeyChar.ToString() };
                                    cin.Write(System.Text.Encoding.UTF8.GetBytes(text)); cin.Flush();
                                }
                            }
                            uint waitMs = keys ? 15u : 100u;
                            uint result;
                            if (warmClaim != null)
                            {
                                result = WaitForSingleObject(warmClaim.WorkerWaitHandle, waitMs);
                                if (result == 0)
                                {
                                    if (!GetExitCodeProcess(warmClaim.WorkerWaitHandle, out exit)) { retireReason = "wait-error"; throw new IOException("warm worker exit code failed"); }
                                    retireReason = exit == 0 ? "guest-exit" : "guest-nonzero-exit";
                                    break;
                                }
                            }
                            else
                            {
                                result = chrix_wait(job, waitMs, out exit);
                                if (result == 0)
                                {
                                    retireReason = exit == 0 ? "guest-exit" : "guest-nonzero-exit";
                                    break;
                                }
                            }
                            if (result != 258) { retireReason = "wait-error"; throw new IOException("wait failed"); }
                            if (Environment.TickCount64 >= deadline)
                            {
                                retireReason = "timeout";
                                Console.Error.WriteLine($"[broker-timeout] appContainer=true capabilities=0 workerElevated={workerElev != 0} jobLimit=1 killedByJob=true timeoutSec={p.Timeout}");
                                throw new TimeoutException("guest deadline");
                            }
                        }
                    }
                    finally { if (keys) Console.TreatControlCAsInput = old; }
                    if (host?.SharesReady == false) throw new IOException("guest exited before its registered 9P mount was verified");
                }
                finally
                {
                    shareStop.Cancel();
                    engine?.Retire();
                    wayland?.Dispose();
                    audio?.Dispose();
                    virgl?.Dispose();
                    if (control != null)
                    {
                        Volatile.Write(ref control.Virgl, null);
                        Volatile.Write(ref control.Wayland, null);
                        Volatile.Write(ref control.Audio, null);
                        Volatile.Write(ref control.Engine, null);
                        control.Revoke = null;
                        Volatile.Write(ref control.Live, null);
                    }
                    if (host != null)
                    {
                        host.Gate.Wait();
                        try { host.Ports = null; host.Engine = null; host.IsolatedShares = null; }
                        finally { host.Gate.Release(); }
                    }
                    live?.Detach(); // Drain outstanding bank operations before closing the worker context.
                    if (warmClaim != null)
                    {
                        if (job != 0) chrix_live_warm_detach(job);
                        SharedCacheService.TryReleaseWarmWorker(warmClaim.WorkerPid, pipeName);
                        CloseHandle(warmClaim.WorkerWaitHandle);
                        Console.Error.WriteLine($"[worker-retire] transport=warm-pool workerPid={warmClaim.WorkerPid} reason={retireReason} exit={exit}");
                    }
                    else if (job != 0)
                    {
                        chrix_close(job); // Closing the job wakes the pipe services and cannot leave a detached worker.
                        Console.Error.WriteLine($"[worker-retire] transport=cold-job workerPid={workerPid} reason={retireReason} exit={exit}");
                    }
                    try
                    {
                        if (reader != null && !reader.Wait(10000)) throw new IOException("output drain timed out");
                        if (rpc != null && !rpc.Wait(10000)) throw new IOException("resource drain timed out");
                        if (etw != null) etw.StopAndWriteRedactedSummary(new { workerPid, cpus = p.Cpus, ramMiB = p.Ram, mode = p.Mode, exit });
                    }
                    finally { telemetry?.DrainAtExit(); }
                }

                if (rangeBlock != null)
                {
                    p.OnRangeStats?.Invoke(rangeBlock.FetchedChunks, rangeBlock.CacheHitChunks, rangeBlock.FetchedBytes, rangeBlock.IsSparseFile);
                    Console.Error.WriteLine($"[range] fetchedChunks={rangeBlock.FetchedChunks} cacheHits={rangeBlock.CacheHitChunks} fetchedBytes={rangeBlock.FetchedBytes} sparse={rangeBlock.IsSparseFile}");
                }
                if (hostCmd != null || shm != null) Console.Error.WriteLine($"[ipc] hostCmdAllowed={hostCmd?.AllowedCalls ?? 0} hostCmdDenied={hostCmd?.DeniedCalls ?? 0} shmOps={shm?.GuestOps ?? 0} shmDenied={shm?.DeniedOps ?? 0}");
                if (computeBridge != null) Console.Error.WriteLine($"[compute] endpoints={computeBridge.Endpoints.Length} streams={computeBridge.TotalStreams} shmJobs={computeBridge.TotalShmJobs} denied={computeBridge.DeniedCalls} timeouts={computeBridge.TimeoutCalls} tx={computeBridge.TotalTxBytes} rx={computeBridge.TotalRxBytes} revoked={computeBridge.Revoked}");
                string tier = accelerated
                    ? "admin-accelerated"
                    : ((largePageBacked || sharedAotPath != null || !string.IsNullOrWhiteSpace(p.CpuAffinity) || warmClaim != null || hasPrioPriv) ? "userspace-with-1a-prep" : "userspace-baseline");
                string netMode = net == null ? "none" : net.TransportMode;
                string diskCache = p.UnsafeDiskCache ? "unsafe" : "durable";
                Console.Error.WriteLine($"[broker] appContainer=true capabilities=0 workerElevated={workerElev != 0} jobLimit=1 tier={tier} largePages={largePageBacked} affinity=0x{appliedAff:x} priority=0x{appliedPrio:x} cpuCapPct={sched.CpuRateCapPct} netFast={fastNet} fwRules={adminFw?.ActiveRules ?? 0} sharedAot={sharedAotPath != null} calls={session.Calls} denied={session.Denied} blkCalls={session.BlkCalls} blkAvgUs={(session.BlkCalls==0?0:session.BlkTicks*1000000.0/System.Diagnostics.Stopwatch.Frequency/session.BlkCalls):F1} blkIoUs={(session.BlkCalls==0?0:session.BlkIoTicks*1000000.0/System.Diagnostics.Stopwatch.Frequency/session.BlkCalls):F1} exit={exit} ioPrio={appliedIoPrio} wsBoost={wsBoosted != 0} warmPool={warmClaim != null} gcLargePages={gcLargePages} fastVerify={fastVerifyAny} netMode={netMode} diskCache={diskCache} egressProxy={secretProxy != null} egressInjected={secretProxy?.InjectedRequests ?? 0} egressBlocked={secretProxy?.BlockedRequests ?? 0} retire={retireReason} revoked={Volatile.Read(ref revokedCount)} lastRevoke={lastRevokedKind ?? "none"} warmLease={epoch:N} dataRing={session.RingActive} dataCalls={dataRing?.Sends ?? 0} dataTx={dataRing?.Sent ?? 0} dataRx={dataRing?.Received ?? 0} ioRing={diskRing != null} ioSubmitted={diskRing?.Submitted ?? 0} ioBatches={diskRing?.Batches ?? 0} ioMax={diskRing?.MaxBatch ?? 0} jumbo={net?.Jumbo == true} {net?.JumboStats}");
                if (rangeBlock?.IntegrityFailure != null)
                    throw new InvalidDataException("range block integrity check failed: " + rangeBlock.IntegrityFailure.Message, rangeBlock.IntegrityFailure);
                if (session.BlkCalls > 0 && (p.Cmdline.Contains("chrix.x64-stats=1", StringComparison.Ordinal) || string.Equals(Environment.GetEnvironmentVariable("CHRIX_BLK_STATS"), "1", StringComparison.Ordinal)))
                {
                    double ms(long t) => t * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
                    double mb(long b) => b / (1024.0 * 1024.0);
                    Console.Error.WriteLine($"[blk-stats] roRead={session.BlkRoReadCnt}/{ms(session.BlkRoReadTicks):F1}ms/{mb(session.BlkRoReadBytes):F2}MiB rwRead={session.BlkRwReadCnt}/{ms(session.BlkRwReadTicks):F1}ms/{mb(session.BlkRwReadBytes):F2}MiB rwWrite={session.BlkRwWriteCnt}/{ms(session.BlkRwWriteTicks):F1}ms/{mb(session.BlkRwWriteBytes):F2}MiB(max={ms(session.BlkRwWriteMaxTicks):F1}ms) rwFlush={session.BlkRwFlushCnt}/{ms(session.BlkRwFlushTicks):F1}ms(max={ms(session.BlkRwFlushMaxTicks):F1}ms) coalesced={session.BlkBatchCoalesced}");
                }
                replay?.WorkerExited(exit);
                return unchecked((int)exit);
            }
            finally
            {
                warmCin?.Dispose(); warmCout?.Dispose(); warmReq?.Dispose(); warmRsp?.Dispose();
                if (warmClaim != null && !warmEnteredWait)
                {
                    SharedCacheService.TryReleaseWarmWorker(warmClaim.WorkerPid, pipeName);
                    CloseHandle(warmClaim.WorkerWaitHandle);
                    Console.Error.WriteLine($"[worker-retire] transport=warm-pool workerPid={warmClaim.WorkerPid} reason=pre-wait-abort exit={exit}");
                }
            }
        }
        finally
        {
            if (lowerVerifyTask != null) { try { _ = lowerVerifyTask.GetAwaiter().GetResult(); } catch { } }
            roLowerStream?.Dispose();
            roBlock?.Dispose();
            if (coldOwnerTask != null)
            {
                try { coldOwnerTask.GetAwaiter().GetResult().Dispose(); } catch { }
            }
        }
    }
}
