// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal sealed record ReFsVolumeInfo(
    string MountPath,
    string VolumeName,
    string Label,
    long ClusterBytes,
    bool SupportsBlockClone,
    long FreeBytes,
    long TotalBytes);

internal sealed record CpuTopologyInfo(
    int LogicalProcessors,
    int PhysicalCores,
    bool IsHybrid,
    int PerformanceCores,
    int EfficiencyCores,
    ulong PerformanceCoreMask,
    ulong EfficiencyCoreMask,
    ulong AllCoresMask,
    ulong RecommendedSmpAffinityMask,
    int SafeMaxHighPriorityCpus);

internal sealed record MulticoreFlowControlInfo(
    int MaxGuestCpus,
    int SafeMaxGuestCpus,
    int MaxConcurrentControlOps,
    int MaxQueuedControlOps,
    int MaxPtySlotsPerGuest,
    int RecommendedCpuCapPct,
    long HostTotalRamMiB,
    long HostAvailableRamMiB,
    long HostAvailableCommitMiB,
    int AdmissionUnitMiB,
    int PerGuestOverheadMiB,
    int AdmissionTotalSlots,
    int AdmissionUsedSlots,
    int AdmissionFreeSlots,
    int MinGuestRamMiB,
    int MaxGuestRamMiB,
    int EstimatedConcurrentDefaultGuests,
    int MaxGuestRamMiBAmd64);

internal sealed record MulticoreGuidanceInfo(
    int RecommendedDefaultCpus,
    int RecommendedBuildCpus,
    int RecommendedLightweightCpus,
    int SafeMaxGuestCpus,
    int MaxGuestCpus,
    int RecommendedDefaultRamMiB,
    int RecommendedBuildRamMiB,
    int RecommendedLightweightRamMiB,
    string RecommendedAffinity,
    string RecommendedPriority,
    int RecommendedCpuCapPct,
    string DefaultCreatePolicy,
    MulticoreFlowControlInfo FlowControl);

internal sealed record AdminPrepReceipt(
    int Version,
    string UpdatedUtc,
    string? DevDriveVhdxPath,
    string? DevDriveMountPath,
    long DevDriveSizeGiB,
    bool ProjFsEnabled,
    bool LargePageGranted,
    bool SymlinkGranted,
    string[] DefenderExclusionPaths,
    bool DevDriveProjFsAllowed = false,
    string? StageRoot = null,
    bool AutoMountTaskRegistered = false,
    bool PriorityGranted = false,
    bool ManageVolumeGranted = false);

internal sealed record HostCapabilityReport(
    int Version,
    string Tier,
    string[] TierReasons,
    bool IsElevated,
    string ElevationType,
    string CurrentUserSid,
    bool HasLargePagePrivilege,
    ulong LargePageMinimumBytes,
    bool HasCreateSymlinkPrivilege,
    bool HasSystemProfilePrivilege,
    bool IsProjFsRunning,
    string ProjFsServiceState,
    bool IsCloudFilesAvailable,
    string PreferredExplorerBackend,
    string HomePath,
    string HomeVolumeRoot,
    string HomeFileSystem,
    long HomeClusterBytes,
    bool HomeSupportsBlockClone,
    bool HasReFsHome,
    bool HasReFsVolume,
    ReFsVolumeInfo[] ReFsVolumes,
    bool IsAdminServicePresent,
    string AdminServiceState,
    string SharedCacheRoot,
    bool SharedCacheAvailable,
    bool HasSignedWinTun,
    CpuTopologyInfo CpuTopology,
    AdminPrepReceipt? AdminPrep,
    string[] RecommendedActions,
    string HomeSource = "ntfs-fallback",
    string? DevDriveAutoRoot = null,
    string PreferredMountRoot = "",
    bool HasIncreaseBasePriorityPrivilege = false,
    bool HasManageVolumePrivilege = false,
    string? SignedWinTunPath = null,
    string? DevDriveDetachedWarning = null,
    MulticoreGuidanceInfo? MulticoreGuidance = null,
    string[]? DefenderPreparedRoots = null);

internal static class HostCapabilities
{
    internal const int MaxKernelGuestCpus = 8; // Matches CONFIG_NR_CPUS=8 in native/g3/build-linux.sh
    internal const string DefaultCacheServiceName = "ChrixCacheService";
    internal const string DefaultCachePipeName = "chrix-admin-cache";
    const uint FileSupportsBlockRefcounting = 0x08000000u;

    internal static string DefaultSharedCacheRoot =>
        Path.GetFullPath(Environment.GetEnvironmentVariable("CHRIX_SHARED_CACHE")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Chrix", "shared-cache"));

    internal static string AdminPrepReceiptPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "admin-prep.json");

    internal static string LegacyNtfsHome =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "environments");

    internal static string LegacyNtfsMountRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "mnt");

    internal static string DefaultStageRoot =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "stage");

    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> WritableVolumeCache = new(StringComparer.OrdinalIgnoreCase);

    internal static bool IsDirectoryWritable(string rootPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath)) return false;
        string full = Path.GetFullPath(rootPath);
        return WritableVolumeCache.GetOrAdd(full, static path =>
        {
            try
            {
                string probe = Path.Combine(path, ".chrix-write-probe-" + Guid.NewGuid().ToString("N"));
                using var _ = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
                return true;
            }
            catch { return false; }
        });
    }

    internal static bool IsVolumeRootWritable(string rootPath) => IsDirectoryWritable(rootPath);

    // A ReFS volume whose existing chrix-home directory is a link or not writable for this user must
    // degrade silently to the next candidate (ultimately the NTFS fallback), never fail at create time.
    static bool IsReFsHomeUsable(string volumeRoot)
    {
        string home = Path.Combine(volumeRoot, "chrix-home");
        try
        {
            if (File.Exists(home)) return false;
            if (!Directory.Exists(home))
            {
                // Directory.Exists is also false when access is denied; distinguish that from absent.
                try { _ = File.GetAttributes(home); return false; }
                catch (FileNotFoundException) { return true; }
                catch (DirectoryNotFoundException) { return true; }
                catch { return false; }
            }
            if (File.GetAttributes(home).HasFlag(FileAttributes.ReparsePoint)) return false;
            return IsDirectoryWritable(home);
        }
        catch { return false; }
    }

    internal static string? TryFindPreferredDevDriveRoot()
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (string.Equals(Environment.GetEnvironmentVariable("CHRIX_NO_AUTO_DEVDRIVE"), "1", StringComparison.Ordinal))
            return null;

        var prep = ReadAdminPrepReceipt();
        if (!string.IsNullOrWhiteSpace(prep?.DevDriveMountPath) && Directory.Exists(prep.DevDriveMountPath))
        {
            var info = InspectPathVolume(prep.DevDriveMountPath);
            if (info.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase) && IsVolumeRootWritable(prep.DevDriveMountPath) && IsReFsHomeUsable(prep.DevDriveMountPath))
                return Path.GetFullPath(prep.DevDriveMountPath);
        }

        const long minUsableBytes = 512L << 20;
        var candidates = EnumerateReFsVolumes()
            .Where(v => !string.IsNullOrWhiteSpace(v.MountPath) && v.TotalBytes >= minUsableBytes && Directory.Exists(v.MountPath))
            .OrderByDescending(v =>
                v.Label.Contains("Dev", StringComparison.OrdinalIgnoreCase) || v.Label.Contains("Chrix", StringComparison.OrdinalIgnoreCase) ? 2 :
                v.SupportsBlockClone ? 1 : 0)
            .ThenByDescending(v => v.FreeBytes);

        foreach (var v in candidates)
        {
            if (IsVolumeRootWritable(v.MountPath) && IsReFsHomeUsable(v.MountPath))
                return Path.GetFullPath(v.MountPath);
        }
        return null;
    }

    internal static (string HomePath, string Source) ResolveEffectiveHome(string? homeOverride = null)
    {
        if (!string.IsNullOrWhiteSpace(homeOverride))
            return (Path.GetFullPath(homeOverride), "explicit");
        string? explicitEnv = Environment.GetEnvironmentVariable("CHRIX_HOME");
        if (!string.IsNullOrWhiteSpace(explicitEnv))
            return (Path.GetFullPath(explicitEnv), "env");
        string? devRoot = TryFindPreferredDevDriveRoot();
        if (devRoot != null)
            return (Path.GetFullPath(Path.Combine(devRoot, "chrix-home")), "devdrive-auto");
        return (Path.GetFullPath(LegacyNtfsHome), "ntfs-fallback");
    }

    internal static (string MountPath, string Source) ResolveDefaultMountRoot(string envName, string backend, string? explicitMountDir = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitMountDir))
            return (Path.GetFullPath(explicitMountDir), "explicit");
        string? customRoot = Environment.GetEnvironmentVariable("CHRIX_MOUNT_ROOT");
        if (!string.IsNullOrWhiteSpace(customRoot))
            return (Path.GetFullPath(Path.Combine(customRoot, envName)), "env");
        if (backend.Equals("projfs", StringComparison.OrdinalIgnoreCase))
        {
            string? devRoot = TryFindPreferredDevDriveRoot();
            if (devRoot != null)
                return (Path.GetFullPath(Path.Combine(devRoot, "chrix-mnt", envName)), "devdrive-auto");
        }
        // Cloud Files (cldflt.sys) only supports NTFS; never auto-place its sync root on ReFS/Dev Drive.
        return (Path.GetFullPath(Path.Combine(LegacyNtfsMountRoot, envName)), "ntfs-fallback");
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Luid { internal uint LowPart; internal int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    struct LuidAndAttributes { internal Luid Luid; internal uint Attributes; }

    [StructLayout(LayoutKind.Sequential)]
    struct TokenPrivilegesSingle { internal uint PrivilegeCount; internal LuidAndAttributes Privilege; }

    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatus { internal uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint; }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, [Out] byte[]? buffer, int length, out int returnLength);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool LookupPrivilegeValueW(string? systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll, ref TokenPrivilegesSingle newState, int bufferLength, nint previousState, nint returnLength);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern nint OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern nint OpenServiceW(nint scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool QueryServiceStatus(nint service, out ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CloseServiceHandle(nint handle);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nuint GetLargePageMinimum();

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumePathNameW(string fileName, [Out] char[] volumePathName, uint bufferLength);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumeInformationW(string rootPathName, [Out] char[]? volumeNameBuffer, uint volumeNameSize, out uint serialNumber, out uint maxComponentLength, out uint fsFlags, [Out] char[] fsNameBuffer, uint fsNameSize);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetDiskFreeSpaceW(string rootPathName, out uint sectorsPerCluster, out uint bytesPerSector, out uint freeClusters, out uint totalClusters);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetDiskFreeSpaceExW(string directoryName, out ulong freeBytesAvailable, out ulong totalBytes, out ulong totalFreeBytes);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern nint FindFirstVolumeW([Out] char[] volumeName, uint bufferLength);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextVolumeW(nint findHandle, [Out] char[] volumeName, uint bufferLength);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool FindVolumeClose(nint findHandle);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumePathNamesForVolumeNameW(string volumeName, [Out] char[]? pathNames, uint bufferLength, out uint returnLength);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetLogicalProcessorInformationEx(int relationshipType, [Out] byte[]? buffer, ref uint returnedLength);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WaitNamedPipeW(string namedPipeName, uint timeoutMs);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(nint hwnd, ref Guid actionId, ref WinTrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WinTrustFileInfo
    {
        internal uint CbStruct;
        internal nint PcwszFilePath;
        internal nint HFile;
        internal nint PgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WinTrustData
    {
        internal uint CbStruct;
        internal nint PPolicyCallbackData;
        internal nint PSipClientData;
        internal uint DwUiChoice;
        internal uint FdwRevocationChecks;
        internal uint DwUnionChoice;
        internal nint PFile;
        internal uint DwStateAction;
        internal nint HStateData;
        internal nint PwszUrlReference;
        internal uint DwProvFlags;
        internal uint DwUiContext;
        internal nint PSignatureSettings;
    }

    internal static (bool Elevated, string ElevationType) QueryElevation()
    {
        if (!OperatingSystem.IsWindows()) return (false, "unknown");
        const uint tokenQuery = 0x0008;
        if (!OpenProcessToken(GetCurrentProcess(), tokenQuery, out var tok)) return (false, "unknown");
        using (tok)
        {
            bool elevated = false;
            var buf = new byte[4];
            if (GetTokenInformation(tok, 20 /* TokenElevation */, buf, buf.Length, out _))
                elevated = BinaryPrimitives.ReadInt32LittleEndian(buf) != 0;
            string et = "unknown";
            if (GetTokenInformation(tok, 18 /* TokenElevationType */, buf, buf.Length, out _))
            {
                et = BinaryPrimitives.ReadInt32LittleEndian(buf) switch
                {
                    1 => "default",
                    2 => "full",
                    3 => "limited",
                    _ => "unknown"
                };
            }
            return (elevated, et);
        }
    }

    internal static string CurrentUserSidString()
    {
        if (!OperatingSystem.IsWindows()) return "";
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return id.User?.Value ?? "";
        }
        catch { return ""; }
    }

    internal static bool HasPrivilege(string privilegeName)
    {
        if (!OperatingSystem.IsWindows()) return false;
        const uint tokenQuery = 0x0008;
        if (!LookupPrivilegeValueW(null, privilegeName, out var want)) return false;
        if (!OpenProcessToken(GetCurrentProcess(), tokenQuery, out var tok)) return false;
        using (tok)
        {
            GetTokenInformation(tok, 3 /* TokenPrivileges */, null, 0, out int len);
            if (len <= 0) return false;
            var buf = new byte[len];
            if (!GetTokenInformation(tok, 3, buf, len, out _)) return false;
            uint count = BinaryPrimitives.ReadUInt32LittleEndian(buf);
            int off = 4;
            for (uint i = 0; i < count && off + 12 <= buf.Length; i++, off += 12)
            {
                uint lo = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off));
                int hi = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(off + 4));
                if (lo == want.LowPart && hi == want.HighPart) return true;
            }
            return false;
        }
    }

    internal static bool TryEnablePrivilege(string privilegeName)
    {
        if (!OperatingSystem.IsWindows()) return false;
        const uint tokenAdjustPrivileges = 0x0020;
        const uint tokenQuery = 0x0008;
        const uint sePrivilegeEnabled = 0x00000002;
        if (!LookupPrivilegeValueW(null, privilegeName, out var luid)) return false;
        if (!OpenProcessToken(GetCurrentProcess(), tokenAdjustPrivileges | tokenQuery, out var tok)) return false;
        using (tok)
        {
            var tp = new TokenPrivilegesSingle
            {
                PrivilegeCount = 1,
                Privilege = new LuidAndAttributes { Luid = luid, Attributes = sePrivilegeEnabled }
            };
            if (!AdjustTokenPrivileges(tok, false, ref tp, Marshal.SizeOf<TokenPrivilegesSingle>(), 0, 0))
                return false;
            return Marshal.GetLastWin32Error() == 0; // ERROR_NOT_ALL_ASSIGNED (1300) means not held
        }
    }

    internal static string QueryServiceState(string serviceName)
    {
        if (!OperatingSystem.IsWindows()) return "unknown";
        const uint scManagerConnect = 0x0001;
        const uint serviceQueryStatus = 0x0004;
        nint scm = OpenSCManagerW(null, null, scManagerConnect);
        if (scm == 0) return "unknown";
        try
        {
            nint svc = OpenServiceW(scm, serviceName, serviceQueryStatus);
            if (svc == 0)
            {
                int err = Marshal.GetLastWin32Error();
                return err == 1060 /* ERROR_SERVICE_DOES_NOT_EXIST */ ? "not-installed" : "unknown";
            }
            try
            {
                if (!QueryServiceStatus(svc, out var st)) return "unknown";
                return st.CurrentState switch
                {
                    1 => "stopped",
                    2 => "start-pending",
                    3 => "stop-pending",
                    4 => "running",
                    5 => "continue-pending",
                    6 => "pause-pending",
                    7 => "paused",
                    _ => "unknown"
                };
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    static string NullTerminated(char[] buf)
    {
        int i = Array.IndexOf(buf, '\0');
        return i >= 0 ? new string(buf, 0, i) : new string(buf);
    }

    internal static (string VolumeRoot, string FileSystem, long ClusterBytes, bool SupportsBlockClone, string Label) InspectPathVolume(string path)
    {
        if (!OperatingSystem.IsWindows()) return ("", "unknown", 4096, false, "");
        string probe = Path.GetFullPath(path);
        while (!Directory.Exists(probe) && !File.Exists(probe))
        {
            string? parent = Path.GetDirectoryName(probe);
            if (string.IsNullOrEmpty(parent) || parent == probe) break;
            probe = parent;
        }
        var volRootBuf = new char[1024];
        string volRoot = GetVolumePathNameW(probe, volRootBuf, (uint)volRootBuf.Length)
            ? NullTerminated(volRootBuf)
            : (Path.GetPathRoot(probe) ?? "");
        if (string.IsNullOrEmpty(volRoot)) return ("", "unknown", 4096, false, "");
        if (!volRoot.EndsWith('\\')) volRoot += "\\";
        var fsBuf = new char[64];
        var labelBuf = new char[256];
        string fs = "unknown", label = "";
        bool supportsClone = false;
        if (GetVolumeInformationW(volRoot, labelBuf, (uint)labelBuf.Length, out _, out _, out uint flags, fsBuf, (uint)fsBuf.Length))
        {
            fs = NullTerminated(fsBuf);
            label = NullTerminated(labelBuf);
            supportsClone = (flags & FileSupportsBlockRefcounting) != 0 || fs.Equals("ReFS", StringComparison.OrdinalIgnoreCase);
        }
        long cluster = 4096;
        if (GetDiskFreeSpaceW(volRoot, out uint spc, out uint bps, out _, out _))
        {
            long c = (long)spc * bps;
            if (c >= 512) cluster = c;
        }
        return (volRoot, fs, cluster, supportsClone, label);
    }

    internal static ReFsVolumeInfo[] EnumerateReFsVolumes()
    {
        var results = new List<ReFsVolumeInfo>();
        if (!OperatingSystem.IsWindows()) return [];
        var volBuf = new char[1024];
        nint h = FindFirstVolumeW(volBuf, (uint)volBuf.Length);
        if (h == 0 || h == -1) return [];
        try
        {
            do
            {
                string volName = NullTerminated(volBuf);
                var fsBuf = new char[64];
                var labelBuf = new char[256];
                if (!GetVolumeInformationW(volName, labelBuf, (uint)labelBuf.Length, out _, out _, out uint flags, fsBuf, (uint)fsBuf.Length))
                    continue;
                string fs = NullTerminated(fsBuf);
                if (!fs.Equals("ReFS", StringComparison.OrdinalIgnoreCase)) continue;
                string label = NullTerminated(labelBuf);
                bool supportsClone = (flags & FileSupportsBlockRefcounting) != 0 || fs.Equals("ReFS", StringComparison.OrdinalIgnoreCase);
                long cluster = 4096;
                if (GetDiskFreeSpaceW(volName, out uint spc, out uint bps, out _, out _))
                    cluster = (long)spc * bps;
                long freeBytes = 0, totalBytes = 0;
                if (GetDiskFreeSpaceExW(volName, out ulong freeAv, out ulong tot, out _))
                {
                    freeBytes = (long)Math.Min((ulong)long.MaxValue, freeAv);
                    totalBytes = (long)Math.Min((ulong)long.MaxValue, tot);
                }
                string mountPath = "";
                GetVolumePathNamesForVolumeNameW(volName, null, 0, out uint needed);
                if (needed > 1)
                {
                    var pathsBuf = new char[needed];
                    if (GetVolumePathNamesForVolumeNameW(volName, pathsBuf, needed, out _))
                        mountPath = NullTerminated(pathsBuf);
                }
                results.Add(new ReFsVolumeInfo(mountPath, volName, label, cluster, supportsClone, freeBytes, totalBytes));
            } while (FindNextVolumeW(h, volBuf, (uint)volBuf.Length));
        }
        finally { FindVolumeClose(h); }
        return results.ToArray();
    }

    internal static CpuTopologyInfo DetectCpuTopology()
    {
        int logical = Math.Max(1, Environment.ProcessorCount);
        ulong allMask = logical >= 64 ? ulong.MaxValue : (1UL << logical) - 1UL;
        if (!OperatingSystem.IsWindows())
            return new CpuTopologyInfo(logical, logical, false, logical, 0, allMask, 0, allMask, allMask, Math.Max(1, logical - 1));

        uint len = 0;
        GetLogicalProcessorInformationEx(0 /* RelationProcessorCore */, null, ref len);
        if (len == 0)
            return new CpuTopologyInfo(logical, logical, false, logical, 0, allMask, 0, allMask, allMask, Math.Max(1, logical - 1));

        var buf = new byte[len];
        if (!GetLogicalProcessorInformationEx(0, buf, ref len))
            return new CpuTopologyInfo(logical, logical, false, logical, 0, allMask, 0, allMask, allMask, Math.Max(1, logical - 1));

        var cores = new List<(byte EffClass, ulong Mask)>();
        int off = 0;
        while (off + 32 <= (int)len)
        {
            int rel = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(off));
            int size = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(off + 4));
            if (size < 32 || off + size > (int)len) break;
            if (rel == 0)
            {
                byte eff = buf[off + 9];
                ushort groupCount = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + 30));
                ulong mask = 0;
                for (int g = 0; g < groupCount && off + 32 + (g + 1) * 16 <= off + size; g++)
                {
                    int gOff = off + 32 + g * 16;
                    ushort grp = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(gOff + 8));
                    if (grp == 0) mask |= BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(gOff));
                }
                if (mask != 0) cores.Add((eff, mask));
            }
            off += size;
        }

        if (cores.Count == 0)
            return new CpuTopologyInfo(logical, logical, false, logical, 0, allMask, 0, allMask, allMask, Math.Max(1, logical - 1));

        byte maxEff = cores.Max(c => c.EffClass);
        byte minEff = cores.Min(c => c.EffClass);
        bool hybrid = maxEff > minEff;
        ulong pMask = 0, eMask = 0, totalMask = 0;
        int pCores = 0, eCores = 0;
        foreach (var c in cores)
        {
            totalMask |= c.Mask;
            if (!hybrid || c.EffClass == maxEff) { pMask |= c.Mask; pCores++; }
            else { eMask |= c.Mask; eCores++; }
        }
        // Always leave at least 1 core free for Windows interactive UI when computing safe SMP mask.
        ulong recMask = pMask != 0 ? pMask : totalMask;
        int recPop = System.Numerics.BitOperations.PopCount(recMask);
        if (recMask == totalMask && recPop > 1)
        {
            // Clear the lowest bit (CPU 0) to keep desktop responsiveness smooth if all cores are P-cores.
            recMask &= recMask - 1;
        }
        int safeMax = Math.Clamp(Math.Max(1, pCores - (hybrid ? 0 : 1)), 1, Math.Min(MaxKernelGuestCpus, Math.Max(1, logical)));
        return new CpuTopologyInfo(logical, cores.Count, hybrid, pCores, eCores, pMask, eMask, totalMask, recMask, safeMax);
    }

    internal static MulticoreGuidanceInfo ComputeMulticoreGuidance(CpuTopologyInfo? topology = null, bool? hasIncreasePriority = null, bool? isElevated = null)
    {
        var topo = topology ?? DetectCpuTopology();
        bool incPrio = hasIncreasePriority ?? HasPrivilege("SeIncreaseBasePriorityPrivilege");
        bool elev = isElevated ?? QueryElevation().Elevated;
        var adm = Admission.Inspect();

        int hostBound = Math.Max(1, Math.Min(MaxKernelGuestCpus, topo.LogicalProcessors));
        int safeRaw = topo.IsHybrid && topo.EfficiencyCores > 0
            ? Math.Max(1, topo.PerformanceCores)
            : (topo.PhysicalCores > 1 ? topo.PhysicalCores - 1 : 1);
        int safeMax = Math.Clamp(safeRaw, 1, hostBound);

        int recLightCpus = 1;
        int recDefaultCpus;
        if (safeMax <= 1)
            recDefaultCpus = 1;
        else if (topo.IsHybrid && topo.PerformanceCores >= 2)
            recDefaultCpus = Math.Clamp(topo.PerformanceCores / 2, 2, safeMax);
        else
            recDefaultCpus = Math.Clamp(Math.Max(1, topo.PhysicalCores / 2), 1, safeMax);
        int recBuildCpus = safeMax;

        int recLightRam = Math.Clamp(64, adm.MinGuestRamMiB, adm.MaxGuestRamMiB);
        int recDefaultRam = adm.HostTotalRamMiB >= 16384 && adm.HostAvailableRamMiB >= 4096
            ? 1024
            : (adm.HostTotalRamMiB >= 8192 && adm.HostAvailableRamMiB >= 2048 ? 512 : 256);
        recDefaultRam = Math.Clamp(recDefaultRam, adm.MinGuestRamMiB, adm.MaxGuestRamMiB);

        int recBuildRam = adm.HostTotalRamMiB >= 16384 && adm.HostAvailableRamMiB >= 6144
            ? adm.MaxGuestRamMiB
            : (adm.HostTotalRamMiB >= 8192 && adm.HostAvailableRamMiB >= 3072 ? 1024 : 512);
        recBuildRam = Math.Clamp(recBuildRam, adm.MinGuestRamMiB, adm.MaxGuestRamMiB);

        string recAffinity = topo.IsHybrid && topo.PerformanceCores >= 2 ? "pcores" : "auto";
        string recPriority = (incPrio || elev) ? "above-normal" : "normal";
        int recCpuCapPct = 85;

        int slotsPerGuest = Math.Max(1, (recDefaultRam + adm.PerGuestOverheadMiB + adm.AdmissionUnitMiB - 1) / adm.AdmissionUnitMiB);
        int bySlots = adm.FreeSlots / slotsPerGuest;
        long byAvailRam = adm.HostAvailableRamMiB > 0 ? adm.HostAvailableRamMiB / Math.Max(1, recDefaultRam) : 0;
        long byAvailCommit = adm.HostAvailableCommitMiB > 0 ? adm.HostAvailableCommitMiB / Math.Max(1, recDefaultRam + adm.PerGuestOverheadMiB) : 0;
        int estGuests = (int)Math.Max(0, Math.Min(bySlots, Math.Min(byAvailRam, byAvailCommit)));

        var flow = new MulticoreFlowControlInfo(
            MaxGuestCpus: MaxKernelGuestCpus,
            SafeMaxGuestCpus: safeMax,
            MaxConcurrentControlOps: Control.MaxActiveOperations,
            MaxQueuedControlOps: Control.MaxPendingOperations,
            MaxPtySlotsPerGuest: GuestTerminal.MaxPtySlots,
            RecommendedCpuCapPct: recCpuCapPct,
            HostTotalRamMiB: adm.HostTotalRamMiB,
            HostAvailableRamMiB: adm.HostAvailableRamMiB,
            HostAvailableCommitMiB: adm.HostAvailableCommitMiB,
            AdmissionUnitMiB: adm.AdmissionUnitMiB,
            PerGuestOverheadMiB: adm.PerGuestOverheadMiB,
            AdmissionTotalSlots: adm.TotalSlots,
            AdmissionUsedSlots: adm.UsedSlots,
            AdmissionFreeSlots: adm.FreeSlots,
            MinGuestRamMiB: adm.MinGuestRamMiB,
            MaxGuestRamMiB: adm.MaxGuestRamMiB,
            MaxGuestRamMiBAmd64: adm.MaxGuestRamMiBAmd64,
            EstimatedConcurrentDefaultGuests: estGuests);

        return new MulticoreGuidanceInfo(
            RecommendedDefaultCpus: recDefaultCpus,
            RecommendedBuildCpus: recBuildCpus,
            RecommendedLightweightCpus: recLightCpus,
            SafeMaxGuestCpus: safeMax,
            MaxGuestCpus: MaxKernelGuestCpus,
            RecommendedDefaultRamMiB: recDefaultRam,
            RecommendedBuildRamMiB: recBuildRam,
            RecommendedLightweightRamMiB: recLightRam,
            RecommendedAffinity: recAffinity,
            RecommendedPriority: recPriority,
            RecommendedCpuCapPct: recCpuCapPct,
            DefaultCreatePolicy: "backward-compatible-1c-default (pass --cpus auto or --ram auto to opt into topology-based sizing)",
            FlowControl: flow);
    }

    internal static bool VerifyAuthenticodeSignature(string filePath)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(filePath)) return false;
        nint pathPtr = Marshal.StringToHGlobalUni(Path.GetFullPath(filePath));
        nint fileInfoPtr = 0;
        try
        {
            var fi = new WinTrustFileInfo
            {
                CbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                PcwszFilePath = pathPtr
            };
            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fi, fileInfoPtr, false);
            var data = new WinTrustData
            {
                CbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                DwUiChoice = 2, // WTD_UI_NONE
                FdwRevocationChecks = 0, // WTD_REVOKE_NONE (offline-safe)
                DwUnionChoice = 1, // WTD_CHOICE_FILE
                PFile = fileInfoPtr,
                DwStateAction = 1, // WTD_STATEACTION_VERIFY
                DwProvFlags = 0x00000010 | 0x00000080 // WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            int hr = WinVerifyTrust(0, ref action, ref data);
            data.DwStateAction = 2; // WTD_STATEACTION_CLOSE
            WinVerifyTrust(0, ref action, ref data);
            return hr == 0;
        }
        catch { return false; }
        finally
        {
            if (fileInfoPtr != 0) Marshal.FreeHGlobal(fileInfoPtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    internal static string? TryFindSignedWinTunPath()
    {
        string? envPath = Environment.GetEnvironmentVariable("CHRIX_WINTUN_DLL");
        string[] candidates = envPath != null
            ? [envPath]
            : [Path.Combine(Program.Runtime, "wintun.dll"), Path.Combine(AppContext.BaseDirectory, "wintun.dll")];
        foreach (string c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && File.Exists(c) && VerifyAuthenticodeSignature(c))
                return Path.GetFullPath(c);
        }
        return null;
    }

    static bool ProbeSignedWinTun() => TryFindSignedWinTunPath() != null;

    internal static string? ReadAdminPrepStageRoot()
    {
        try
        {
            string p = AdminPrepReceiptPath;
            if (!File.Exists(p)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllBytes(p));
            return doc.RootElement.TryGetProperty("StageRoot", out var sr) && sr.ValueKind == JsonValueKind.String ? sr.GetString() : null;
        }
        catch { return null; }
    }

    internal static AdminPrepReceipt? ReadAdminPrepReceipt()
    {
        try
        {
            string p = AdminPrepReceiptPath;
            if (!File.Exists(p)) return null;
            return JsonSerializer.Deserialize<AdminPrepReceipt>(File.ReadAllBytes(p));
        }
        catch { return null; }
    }

    internal static bool IsNamedPipeReachable(string pipeName)
    {
        if (!OperatingSystem.IsWindows()) return false;
        string full = pipeName.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
            ? pipeName
            : @"\\.\pipe\" + pipeName;
        if (WaitNamedPipeW(full, 150)) return true;
        int err = Marshal.GetLastWin32Error();
        // ERROR_SEM_TIMEOUT (121) means the pipe exists and is just busy; ERROR_FILE_NOT_FOUND (2) means absent.
        return err == 121;
    }

    internal static HostCapabilityReport Probe(string? homeOverride = null, string? cachePipeName = null, string? sharedCacheRoot = null)
    {
        var (elevated, elevType) = QueryElevation();
        string userSid = CurrentUserSidString();
        bool hasLargePages = HasPrivilege("SeLockMemoryPrivilege");
        ulong largePageMin = OperatingSystem.IsWindows() ? (ulong)GetLargePageMinimum() : 0UL;
        bool hasSymlink = HasPrivilege("SeCreateSymbolicLinkPrivilege");
        bool hasSysProf = HasPrivilege("SeSystemProfilePrivilege");
        bool hasIncPrio = HasPrivilege("SeIncreaseBasePriorityPrivilege");
        bool hasManageVol = HasPrivilege("SeManageVolumePrivilege");

        string sysDir = Environment.SystemDirectory;
        bool projDll = OperatingSystem.IsWindows() && File.Exists(Path.Combine(sysDir, "ProjectedFSLib.dll"));
        string projState = QueryServiceState("PrjFlt");
        bool projRunning = projDll && projState == "running";

        bool cfDll = OperatingSystem.IsWindows() && File.Exists(Path.Combine(sysDir, "cldapi.dll"));
        string cfState = QueryServiceState("cldflt");
        bool cfAvail = cfDll && cfState == "running";
        string preferredExplorer = projRunning ? "projfs" : (cfAvail ? "cloudfiles" : "none");

        string homeOverrideSafe = homeOverride ?? "";
        var (home, homeSource) = ResolveEffectiveHome(string.IsNullOrWhiteSpace(homeOverrideSafe) ? null : homeOverrideSafe);
        string? devDriveAutoRoot = TryFindPreferredDevDriveRoot();
        var (prefMountRoot, _) = ResolveDefaultMountRoot("<env>", preferredExplorer);
        var (homeVol, homeFs, homeCluster, homeClone, _) = InspectPathVolume(home);
        bool hasReFsHome = homeFs.Equals("ReFS", StringComparison.OrdinalIgnoreCase);
        var refsVols = EnumerateReFsVolumes();
        bool hasReFsVol = hasReFsHome || refsVols.Length > 0;

        string svcState = QueryServiceState(DefaultCacheServiceName);
        string pipe = cachePipeName ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? DefaultCachePipeName;
        bool pipeReachable = IsNamedPipeReachable(pipe);
        string effectiveSvcState = svcState == "running" ? "running" : (pipeReachable ? "pipe-only" : svcState);
        bool adminSvcPresent = svcState == "running" || pipeReachable;

        string cacheRoot = Path.GetFullPath(sharedCacheRoot ?? DefaultSharedCacheRoot);
        bool cacheAvail = Directory.Exists(cacheRoot) && File.Exists(Path.Combine(cacheRoot, "manifest.json"));

        string? signedWinTunPath = TryFindSignedWinTunPath();
        bool hasWinTun = signedWinTunPath != null;
        var topo = DetectCpuTopology();
        var multicore = ComputeMulticoreGuidance(topo, hasIncPrio, elevated);
        var prep = ReadAdminPrepReceipt();

        string? detachedWarning = null;
        if (!string.IsNullOrWhiteSpace(prep?.DevDriveVhdxPath) && File.Exists(prep.DevDriveVhdxPath))
        {
            bool mountedOk = !string.IsNullOrWhiteSpace(prep.DevDriveMountPath)
                && Directory.Exists(prep.DevDriveMountPath)
                && InspectPathVolume(prep.DevDriveMountPath).FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase);
            if (!mountedOk)
            {
                detachedWarning = $"Configured Dev Drive VHDX '{prep.DevDriveVhdxPath}' is currently detached (likely after a Windows reboot); falling back to NTFS until re-attached via 'chrix setup-admin --apply --attach-existing \"{prep.DevDriveVhdxPath}\" --mount \"{prep.DevDriveMountPath ?? "R:"}\"'.";
            }
        }

        var reasons = new List<string>();
        if (hasReFsHome) reasons.Add("home-on-refs-block-clone");
        if (projRunning) reasons.Add("projfs-running");
        if (hasLargePages) reasons.Add("large-pages-privilege");
        if (hasSymlink) reasons.Add("symlink-privilege");
        if (hasIncPrio) reasons.Add("increase-base-priority-privilege");
        if (hasManageVol) reasons.Add("manage-volume-privilege");
        if (adminSvcPresent || cacheAvail) reasons.Add("shared-readonly-cache");
        if (elevated) reasons.Add("elevated-session");
        if (hasSysProf) reasons.Add("etw-system-profile-privilege");
        if (hasWinTun) reasons.Add("signed-wintun-present");

        string tier = elevated
            ? "admin-accelerated"
            : (reasons.Count > 0 ? "userspace-with-1a-prep" : "userspace-baseline");
        if (reasons.Count == 0) reasons.Add("ordinary-user-zero-privilege-baseline");

        var recs = new List<string>();
        if (detachedWarning != null) recs.Add(detachedWarning);
        if (!hasReFsHome)
            recs.Add(hasReFsVol
                ? $"Mounted ReFS volume detected ({refsVols.FirstOrDefault(v => !string.IsNullOrEmpty(v.MountPath))?.MountPath ?? "ReFS"}); unset CHRIX_HOME or grant write access so Chrix selects it automatically for instant block-clone forks."
                : "Run 'chrix setup-admin --devdrive' once as Administrator to create a ReFS Dev Drive VHDX; once mounted, Chrix uses it automatically and falls back to NTFS when absent.");
        else if (homeSource == "devdrive-auto" && Directory.Exists(LegacyNtfsHome) && Directory.EnumerateDirectories(LegacyNtfsHome).Any(d => !Path.GetFileName(d).StartsWith('.')))
            recs.Add($"Legacy NTFS environments exist at '{LegacyNtfsHome}'; inspect them with CHRIX_HOME=\"{LegacyNtfsHome}\".");
        if (!projRunning)
            recs.Add("Run 'chrix setup-admin --enable-projfs' once as Administrator to unlock the low-latency ProjFS Explorer backend (Cloud Files API remains available on NTFS without admin).");
        if (!hasLargePages)
            recs.Add("Run 'chrix setup-admin --grant-large-pages' once as Administrator to allow 2 MiB MEM_LARGE_PAGES guest RAM backing.");
        if (!hasIncPrio)
            recs.Add("Run 'chrix setup-admin --grant-priority' once as Administrator to allow bounded HIGH_PRIORITY_CLASS + IoPriorityHintHigh without per-run elevation.");
        if (!hasManageVol)
            recs.Add("Run 'chrix setup-admin --grant-manage-volume' once as Administrator to allow SetFileValidData on newly created full-overwrite disk imports.");
        if (!adminSvcPresent)
            recs.Add("Optionally install 'chrix admin-cache install-service' as Administrator for zero-copy read-only AOT/image sharing and pinned digest verification across multiple agents.");

        return new HostCapabilityReport(
            Version: 1,
            Tier: tier,
            TierReasons: reasons.ToArray(),
            IsElevated: elevated,
            ElevationType: elevType,
            CurrentUserSid: userSid,
            HasLargePagePrivilege: hasLargePages,
            LargePageMinimumBytes: largePageMin,
            HasCreateSymlinkPrivilege: hasSymlink,
            HasSystemProfilePrivilege: hasSysProf,
            IsProjFsRunning: projRunning,
            ProjFsServiceState: projState,
            IsCloudFilesAvailable: cfAvail,
            PreferredExplorerBackend: preferredExplorer,
            HomePath: home,
            HomeVolumeRoot: homeVol,
            HomeFileSystem: homeFs,
            HomeClusterBytes: homeCluster,
            HomeSupportsBlockClone: homeClone,
            HasReFsHome: hasReFsHome,
            HasReFsVolume: hasReFsVol,
            ReFsVolumes: refsVols,
            IsAdminServicePresent: adminSvcPresent,
            AdminServiceState: effectiveSvcState,
            SharedCacheRoot: cacheRoot,
            SharedCacheAvailable: cacheAvail,
            HasSignedWinTun: hasWinTun,
            CpuTopology: topo,
            AdminPrep: prep,
            RecommendedActions: recs.ToArray(),
            HomeSource: homeSource,
            DevDriveAutoRoot: devDriveAutoRoot,
            PreferredMountRoot: prefMountRoot,
            HasIncreaseBasePriorityPrivilege: hasIncPrio,
            HasManageVolumePrivilege: hasManageVol,
            SignedWinTunPath: signedWinTunPath,
            DevDriveDetachedWarning: detachedWarning,
            MulticoreGuidance: multicore,
            // Receipt only. Host policy may have changed since provisioning.
            DefenderPreparedRoots: (prep?.DefenderExclusionPaths ?? []).Intersect(
                [home, DefaultStageRoot, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "jitcache-v2")],
                StringComparer.OrdinalIgnoreCase).ToArray());
    }
}
