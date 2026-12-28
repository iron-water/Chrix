// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Chrix.Product;

internal sealed class ResolvedMountPlan
{
    internal ResolvedMountPlan(string backend, string mountRoot, string rootSource, string bridgePath, string effectiveTier)
    {
        Backend = backend;
        MountRoot = mountRoot;
        RootSource = rootSource;
        BridgePath = bridgePath;
        EffectiveTier = effectiveTier;
    }
    internal string Backend { get; set; }
    internal string MountRoot { get; set; }
    internal string RootSource { get; set; }
    internal string BridgePath { get; set; }
    internal string EffectiveTier { get; set; }
}

/*
 * Unified Explorer / local IDE mount coordinator.
 *
 * Precedence ("Dev Drive first -> NTFS fallback"):
 *   1. Dev Drive (ReFS) + ProjFS (`PrjFlt`) when Client-ProjFS is running; automatically falls back
 *      the mount root to NTFS if the target Dev Drive has not yet allowlisted `PrjFlt`.
 *   2. NTFS + ProjFS when Client-ProjFS is running without a Dev Drive.
 *   3. NTFS + Cloud Files (`cldapi.dll` / `cldflt.sys`) as zero-admin userspace fallback.
 *
 * Both backends share the single resident `GuestWorkspaceClient` (authenticated 127.0.0.1 helper +
 * pipe-streamed byte-windowed transfers, zero per-op python forks and zero temporary download files).
 */
internal static class ExplorerMount
{
    internal const string ProjDll = "projfsbridge.dll";
    internal const string CfDll = "cfbridge.dll";

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int PrjListDirDelegate(string relPath, nint listCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int PrjStatDelegate(string relPath, out int isDir, out long size, out long mtimeFileTime);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int PrjReadDataDelegate(string relPath, ulong offset, uint length, nint writerCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int PrjNotifyDelegate(int eventType, string relPath, string destRelPath, int isDir);

    [DllImport(ProjDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_prj_start(string rootPath, PrjListDirDelegate onListDir, PrjStatDelegate onStat, PrjReadDataDelegate onReadData, PrjNotifyDelegate onNotify, out nint handle);

    [DllImport(ProjDll, ExactSpelling = true)]
    static extern int chrix_prj_stop(nint handle);

    [DllImport(ProjDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_prj_add_dir_entry(nint listCtx, string name, int isDir, long size, long mtimeFileTime);

    [DllImport(ProjDll, ExactSpelling = true)]
    static extern int chrix_prj_write_data(nint writerCtx, byte[] data, ulong byteOffset, uint length);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int CfFetchDirDelegate(string relPath, nint dirCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int CfFetchDataDelegate(string relPath, long offset, long length, nint dataCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate void CfNotifyPathDelegate(string relPath, int flags);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int CfAckPathDelegate(string relPath, int flags);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int CfAckRenameDelegate(string oldRelPath, string newRelPath, int flags);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_register(string rootPath, string providerName, string providerVersion);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_unregister(string rootPath);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_connect(string rootPath, CfFetchDirDelegate onFetchDir, CfFetchDataDelegate onFetchData, CfNotifyPathDelegate onClose, CfAckPathDelegate onDelete, CfAckRenameDelegate onRename, out nint handle);

    [DllImport(CfDll, ExactSpelling = true)]
    static extern int chrix_cf_disconnect(nint handle);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_add_dir_entry(nint dirCtx, string name, int isDir, long size, long mtimeFileTime, [MarshalAs(UnmanagedType.LPUTF8Str)] string identityUtf8);

    [DllImport(CfDll, ExactSpelling = true)]
    static extern int chrix_cf_transfer_data(nint dataCtx, nint buffer, long offset, long length);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_get_sync_state(string fullPath, out int isPlaceholder, out int isInSync);

    [DllImport(CfDll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int chrix_cf_mark_in_sync(string fullPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string identityUtf8, long mtimeFileTime);

    static readonly HashSet<string> LoadedDlls = new(StringComparer.OrdinalIgnoreCase);

    internal static string? FindBridgeDll(string dllName, string envOverride)
    {
        string localBin = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "bin");
        foreach (string? candidate in new[]
        {
            Environment.GetEnvironmentVariable(envOverride),
            Path.Combine(AppContext.BaseDirectory, dllName),
            Path.Combine(Program.Runtime, dllName),
            Path.Combine(localBin, dllName),
        })
        {
            if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
                return Path.GetFullPath(candidate);
        }
        return null;
    }

    static string RequireBridgeDll(string dllName, string envOverride, string hint)
        => FindBridgeDll(dllName, envOverride) ?? throw new FileNotFoundException($"Missing {dllName}; {hint}");

    internal static void EnsureBridgeLoaded(string bridgePath)
    {
        string full = Path.GetFullPath(bridgePath);
        lock (LoadedDlls)
        {
            if (LoadedDlls.Add(full))
                NativeLibrary.Load(full);
        }
    }

    internal static ResolvedMountPlan ResolveMountPlan(string envName, string requestedBackend, string? explicitMountDir = null, string? bridgeOverride = null)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows Explorer mounts require Windows 10/11");

        var caps = HostCapabilities.Probe();
        string req = requestedBackend.ToLowerInvariant();
        string backend;
        if (req == "projfs")
        {
            if (!caps.IsProjFsRunning)
                throw new PlatformNotSupportedException("Client-ProjFS (PrjFlt) is not running. Run 'chrix setup-admin --enable-projfs' as Administrator once, or use '--backend auto' (Cloud Files fallback).");
            backend = "projfs";
        }
        else if (req is "cloudfiles" or "cf")
        {
            if (!caps.IsCloudFilesAvailable)
                throw new PlatformNotSupportedException("Windows Cloud Files API (cldflt) is not available.");
            backend = "cloudfiles";
        }
        else if (req == "auto")
        {
            string? proj = bridgeOverride ?? FindBridgeDll(ProjDll, "CHRIX_PROJFS_BRIDGE");
            string? cf = bridgeOverride ?? FindBridgeDll(CfDll, "CHRIX_CLOUDFILES_BRIDGE");
            if (caps.IsProjFsRunning && proj != null) backend = "projfs";
            else if (caps.IsCloudFilesAvailable && cf != null) backend = "cloudfiles";
            else if (caps.IsProjFsRunning) backend = "projfs";
            else if (caps.IsCloudFilesAvailable) backend = "cloudfiles";
            else throw new PlatformNotSupportedException("Neither ProjFS nor Cloud Files API is available on this host.");
        }
        else
        {
            throw new ArgumentException("unknown mount backend (expected auto|projfs|cloudfiles)");
        }

        string bridge = !string.IsNullOrWhiteSpace(bridgeOverride)
            ? Path.GetFullPath(bridgeOverride)
            : backend == "projfs"
                ? RequireBridgeDll(ProjDll, "CHRIX_PROJFS_BRIDGE", "build via tools/chrix-build.ps1 or pass --backend cloudfiles")
                : RequireBridgeDll(CfDll, "CHRIX_CLOUDFILES_BRIDGE", "build via `python tools/chrix-cloudfiles.py build`");

        var (mountRoot, rootSource) = HostCapabilities.ResolveDefaultMountRoot(envName, backend, explicitMountDir);
        if (mountRoot.Length > 200)
            throw new ArgumentException("mount root path is too long for Explorer placeholders");

        if (backend == "cloudfiles")
        {
            var vol = HostCapabilities.InspectPathVolume(mountRoot);
            if (!string.IsNullOrEmpty(vol.FileSystem) && !vol.FileSystem.Equals("unknown", StringComparison.OrdinalIgnoreCase)
                && !vol.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Cloud Files (cldflt.sys) only supports NTFS volumes and cannot mount '{mountRoot}' ({vol.FileSystem}); " +
                    "use '--backend projfs' on ReFS/Dev Drive or choose an NTFS '--root' / unset CHRIX_MOUNT_ROOT.");
            }
        }

        string tier = backend == "projfs"
            ? (rootSource == "devdrive-auto" ? "devdrive-projfs" : caps.Tier)
            : "userspace-baseline";
        return new ResolvedMountPlan(backend, mountRoot, rootSource, bridge, tier);
    }

    internal static int Mount(string envName, string guestRoot, string? mountDir, string backendReq, bool verbose = false)
    {
        var inst = Workspace.Get(envName);
        var plan = ResolveMountPlan(envName, backendReq, mountDir);
        using var fs = new GuestWorkspaceClient(inst, guestRoot);

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; cts.Cancel(); };
        Console.CancelKeyPress += onCancel;

        try
        {
            // Pre-warm guest listing daemon and root directory cache before exposing the mount root to Explorer,
            // preventing Explorer's initial COM shell probe storm from hitting cold helper startup.
            try { fs.EnsureHelpers(); _ = fs.List(""); } catch { }

            if (plan.Backend == "projfs")
            {
                return RunProjFs(fs, envName, guestRoot, plan, verbose, cts.Token, readyDir =>
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        mounted = true,
                        backend = plan.Backend,
                        tier = plan.EffectiveTier,
                        environment = envName,
                        guestRoot,
                        mountDir = readyDir,
                        rootSource = string.Equals(readyDir, plan.MountRoot, StringComparison.OrdinalIgnoreCase) ? plan.RootSource : "ntfs-fallback"
                    }, Workspace.Json));
                    Console.Out.Flush();
                });
            }

            return RunCloudFiles(fs, envName, guestRoot, plan, verbose, cts.Token, readyDir =>
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    mounted = true,
                    backend = "cloudfiles",
                    tier = "userspace-baseline",
                    environment = envName,
                    guestRoot,
                    mountDir = readyDir,
                    rootSource = plan.RootSource
                }, Workspace.Json));
                Console.Out.Flush();
            });
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }

    static byte[]? ReadLocalWithRetry(string fullPath, long maxBytes)
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                using var s = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (s.Length > maxBytes) throw new IOException("file exceeds mount write limit");
                byte[] buf = new byte[s.Length];
                s.ReadExactly(buf);
                return buf;
            }
            catch (IOException) when (attempt < 9) { Thread.Sleep(40); }
            catch (FileNotFoundException) { return null; }
        }
        return null;
    }

    sealed class ProjFsUnavailableException : Exception
    {
        internal ProjFsUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
    }

    static bool IsProjFsStartupFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException;

    internal static int RunProjFs(
        GuestWorkspaceClient fs,
        string envName,
        string guestRoot,
        ResolvedMountPlan plan,
        bool verbose,
        CancellationToken cancel,
        Action<string> onReady,
        Func<Exception, int>? onFailure = null)
    {
        try
        {
            return RunProjFsCore(fs, envName, guestRoot, plan, verbose, cancel, onReady, onFailure);
        }
        catch (ProjFsUnavailableException ex)
        {
            if (!TrySwitchToCloudFilesFallback(plan, envName, out string? note))
                throw;
            Console.Error.WriteLine($"[mount] note: ProjFS unavailable ({ex.Message}); {note}.");
            return RunCloudFiles(fs, envName, guestRoot, plan, verbose, cancel, onReady, onFailure);
        }
    }

    // Losing ProjFS (for example PrjFlt not allowlisted on a Dev Drive, or a missing/denied filter)
    // degrades without data loss to Cloud Files on NTFS when that backend is available.
    static bool TrySwitchToCloudFilesFallback(ResolvedMountPlan plan, string envName, out string? note)
    {
        note = null;
        if (!OperatingSystem.IsWindows()) return false;
        string sysDir = Environment.SystemDirectory;
        bool cfAvailable = File.Exists(Path.Combine(sysDir, "cldapi.dll"))
            && HostCapabilities.QueryServiceState("cldflt") == "running";
        if (!cfAvailable) return false;
        string? cfBridge = FindBridgeDll(CfDll, "CHRIX_CLOUDFILES_BRIDGE");
        if (cfBridge == null) return false;
        string cfRoot = plan.RootSource is "explicit" or "env"
            ? plan.MountRoot
            : Path.GetFullPath(Path.Combine(HostCapabilities.LegacyNtfsMountRoot, envName));
        if (cfRoot.Length > 200) return false;
        var vol = HostCapabilities.InspectPathVolume(cfRoot);
        if (!string.IsNullOrEmpty(vol.FileSystem) && !vol.FileSystem.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            && !vol.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
            return false;
        plan.Backend = "cloudfiles";
        plan.MountRoot = cfRoot;
        if (plan.RootSource == "devdrive-auto") plan.RootSource = "ntfs-fallback";
        plan.BridgePath = cfBridge;
        plan.EffectiveTier = "userspace-baseline";
        note = $"falling back to Cloud Files at '{cfRoot}'";
        return true;
    }

    static int RunProjFsCore(
        GuestWorkspaceClient fs,
        string envName,
        string guestRoot,
        ResolvedMountPlan plan,
        bool verbose,
        CancellationToken cancel,
        Action<string> onReady,
        Func<Exception, int>? onFailure = null)
    {
        try { EnsureBridgeLoaded(plan.BridgePath); }
        catch (Exception ex) when (IsProjFsStartupFailure(ex))
        {
            throw new ProjFsUnavailableException($"ProjFS bridge load failed: {ex.GetBaseException().Message}", ex);
        }

        string activeDir = plan.MountRoot;
        try { Directory.CreateDirectory(activeDir); }
        catch (Exception ex) when (IsProjFsStartupFailure(ex))
        {
            throw new ProjFsUnavailableException($"ProjFS mount root unavailable: {ex.GetBaseException().Message}", ex);
        }

        var pathLocks = new ConcurrentDictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);
        var lastUploadedSha = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var pendingZeroCreate = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var workQueue = new BlockingCollection<Action>(new ConcurrentQueue<Action>());

        void SyncLocal(string rel, bool isDir, string source)
        {
            var gate = pathLocks.GetOrAdd(rel, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                string full = Path.Combine(activeDir, rel.Replace('/', Path.DirectorySeparatorChar));
                if (isDir)
                {
                    if (!Directory.Exists(full) || File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint)) return;
                    fs.Mkdir(rel);
                    if (verbose) Console.Error.WriteLine($"[projfs:{source}] MKDIR '{rel}'");
                    return;
                }
                if (!File.Exists(full) || File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint)) return;
                byte[]? data = ReadLocalWithRetry(full, GuestWorkspaceClient.MaxHydrate);
                if (data == null) return;
                string sha = Convert.ToHexStringLower(SHA256.HashData(data));
                if (lastUploadedSha.TryGetValue(rel, out string? prev) && prev == sha) return;
                fs.Write(rel, data);
                lastUploadedSha[rel] = sha;
                if (verbose) Console.Error.WriteLine($"[projfs:{source}] WRITE '{rel}' ({data.Length} B)");
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[projfs:{source}] write error '{rel}': {ex.GetBaseException().Message}");
            }
            finally
            {
                gate.Release();
            }
        }

        var worker = Task.Run(() =>
        {
            foreach (var action in workQueue.GetConsumingEnumerable())
            {
                try { action(); }
                catch (Exception ex) { Console.Error.WriteLine("[projfs] sync error: " + ex.GetBaseException().Message); }
            }
        });

        var createPump = Task.Run(() =>
        {
            while (!cancel.IsCancellationRequested && !workQueue.IsAddingCompleted)
            {
                long now = Environment.TickCount64;
                foreach (var kv in pendingZeroCreate.ToArray())
                {
                    if (now >= kv.Value && pendingZeroCreate.TryRemove(kv.Key, out _) && !workQueue.IsAddingCompleted)
                        workQueue.Add(() => SyncLocal(kv.Key, false, "create"));
                }
                Thread.Sleep(25);
            }
        });

        PrjListDirDelegate onList = (rel, listCtx) =>
        {
            try
            {
                var items = fs.List(rel ?? "");
                if (verbose) Console.Error.WriteLine($"[projfs] LIST '{rel}' -> {items.Count}");
                foreach (var it in items)
                    chrix_prj_add_dir_entry(listCtx, it.Name, it.IsDir ? 1 : 0, it.Size, it.MtimeFileTime);
                return 0;
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[projfs] LIST '{rel}' err: {ex.GetBaseException().Message}");
                return -1;
            }
        };

        PrjStatDelegate onStat = (string rel, out int isDir, out long size, out long mtimeFt) =>
        {
            isDir = 0; size = 0; mtimeFt = 0;
            try
            {
                var st = fs.TryStat(rel ?? "");
                if (st == null) return -1;
                isDir = st.IsDir ? 1 : 0;
                size = st.Size;
                mtimeFt = st.MtimeFileTime;
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[projfs] STAT '{rel}' err: {ex.GetBaseException().Message}");
                return -1;
            }
        };

        PrjReadDataDelegate onRead = (rel, offset, length, writerCtx) =>
        {
            try
            {
                byte[] slice = fs.ReadRange(rel ?? "", (long)offset, length);
                if (slice.Length == 0) return 0;
                int hr = chrix_prj_write_data(writerCtx, slice, offset, (uint)slice.Length);
                if (verbose) Console.Error.WriteLine($"[projfs] READ '{rel}' off={offset} len={slice.Length} hr=0x{hr:x8}");
                return hr == 0 ? 0 : -1;
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[projfs] READ '{rel}' err: {ex.GetBaseException().Message}");
                return -1;
            }
        };

        PrjNotifyDelegate onNotify = (ev, rel, dstRel, isDir) =>
        {
            try
            {
                if (ev == 5) // PRJ_NOTIFICATION_PRE_DELETE (synchronous veto gate)
                {
                    if (string.IsNullOrEmpty(rel)) return -1;
                    pendingZeroCreate.TryRemove(rel, out _);
                    lastUploadedSha.TryRemove(rel, out _);
                    fs.Delete(rel);
                    if (verbose) Console.Error.WriteLine($"[projfs] PRE_DELETE allow '{rel}'");
                    return 0;
                }
                if (ev == 6) // PRJ_NOTIFICATION_PRE_RENAME (synchronous veto gate)
                {
                    if (string.IsNullOrEmpty(rel)) return 0;
                    pendingZeroCreate.TryRemove(rel, out _);
                    lastUploadedSha.TryRemove(rel, out _);
                    if (string.IsNullOrEmpty(dstRel))
                    {
                        fs.Delete(rel);
                        if (verbose) Console.Error.WriteLine($"[projfs] PRE_RENAME move-out delete '{rel}'");
                        return 0;
                    }
                    try
                    {
                        fs.Rename(rel, dstRel);
                        if (verbose) Console.Error.WriteLine($"[projfs] PRE_RENAME allow '{rel}' -> '{dstRel}'");
                        return 0;
                    }
                    catch (GuestFsRefusedException ex) when (ex.Status == 404)
                    {
                        // Handle editor atomic-save race: freshly created local temp file not closed/uploaded yet.
                        string srcFull = Path.Combine(activeDir, rel.Replace('/', Path.DirectorySeparatorChar));
                        if ((File.Exists(srcFull) || Directory.Exists(srcFull))
                            && !File.GetAttributes(srcFull).HasFlag(FileAttributes.ReparsePoint))
                        {
                            return 0;
                        }
                        Console.Error.WriteLine($"[projfs] PRE_RENAME veto '{rel}' -> '{dstRel}': {ex.Message}");
                        return -1;
                    }
                }
                if (ev == 3) // POST DELETE (cache cleanup only)
                {
                    if (!string.IsNullOrEmpty(rel))
                    {
                        pendingZeroCreate.TryRemove(rel, out _);
                        lastUploadedSha.TryRemove(rel, out _);
                        fs.Invalidate(rel);
                    }
                    return 0;
                }
                if (ev == 4) // POST RENAME
                {
                    if (!string.IsNullOrEmpty(rel))
                    {
                        lastUploadedSha.TryRemove(rel, out _);
                        fs.Invalidate(rel);
                    }
                    if (!string.IsNullOrEmpty(dstRel))
                    {
                        fs.Invalidate(dstRel);
                        if (string.IsNullOrEmpty(rel) && !workQueue.IsAddingCompleted)
                            workQueue.Add(() => SyncLocal(dstRel, isDir != 0, "move-in"));
                    }
                    return 0;
                }
                if (ev == 1 && !string.IsNullOrEmpty(rel)) // FILE_HANDLE_CLOSED_FILE_MODIFIED
                {
                    pendingZeroCreate.TryRemove(rel, out _);
                    lastUploadedSha.TryRemove(rel, out _);
                    if (!workQueue.IsAddingCompleted) workQueue.Add(() => SyncLocal(rel, isDir != 0, "modify"));
                }
                else if (ev == 2 && !string.IsNullOrEmpty(rel)) // NEW_FILE_CREATED
                {
                    if (isDir != 0)
                    {
                        if (!workQueue.IsAddingCompleted) workQueue.Add(() => SyncLocal(rel, true, "mkdir"));
                    }
                    else
                    {
                        // Defer slightly so normal Create+Write+Close lets `ev==1` publish final bytes in one shot,
                        // while empty 0-byte creations still propagate cleanly after 45 ms.
                        pendingZeroCreate[rel] = Environment.TickCount64 + 45;
                    }
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[projfs] notify veto ev={ev} '{rel}': {ex.GetBaseException().Message}");
                return -1;
            }
        };

        void AbortStartup()
        {
            workQueue.CompleteAdding();
            try { worker.Wait(3000); } catch { }
            try { createPump.Wait(1000); } catch { }
            workQueue.Dispose();
        }

        int hr;
        nint handle = 0;
        try { hr = chrix_prj_start(activeDir, onList, onStat, onRead, onNotify, out handle); }
        catch (Exception ex) when (IsProjFsStartupFailure(ex))
        {
            AbortStartup();
            throw new ProjFsUnavailableException($"PrjStartVirtualizing failed: {ex.GetBaseException().Message}", ex);
        }
        if (hr != 0 && plan.RootSource == "devdrive-auto")
        {
            string fallbackDir = Path.GetFullPath(Path.Combine(HostCapabilities.LegacyNtfsMountRoot, envName));
            Console.Error.WriteLine(
                $"[mount] note: Dev Drive blocked ProjFS at '{activeDir}' (0x{hr:x8}); " +
                $"run 'chrix setup-admin --devdrive --apply' to allow PrjFlt on Dev Drive. Falling back to NTFS '{fallbackDir}'.");
            activeDir = fallbackDir;
            try
            {
                Directory.CreateDirectory(activeDir);
                hr = chrix_prj_start(activeDir, onList, onStat, onRead, onNotify, out handle);
            }
            catch (Exception ex) when (IsProjFsStartupFailure(ex))
            {
                AbortStartup();
                throw new ProjFsUnavailableException($"PrjStartVirtualizing failed on NTFS fallback: {ex.GetBaseException().Message}", ex);
            }
        }
        if (hr != 0)
        {
            AbortStartup();
            throw new ProjFsUnavailableException($"PrjStartVirtualizing failed: 0x{hr:x8}");
        }

        try
        {
            onReady(activeDir);
            cancel.WaitHandle.WaitOne();
            Thread.Sleep(150);
            return 0;
        }
        finally
        {
            chrix_prj_stop(handle);
            workQueue.CompleteAdding();
            try { worker.Wait(3000); } catch { }
            try { createPump.Wait(1000); } catch { }
            workQueue.Dispose();
            GC.KeepAlive(onList); GC.KeepAlive(onStat); GC.KeepAlive(onRead); GC.KeepAlive(onNotify);
        }
    }

    internal static int RunCloudFiles(
        GuestWorkspaceClient fs,
        string envName,
        string guestRoot,
        ResolvedMountPlan plan,
        bool verbose,
        CancellationToken cancel,
        Action<string> onReady,
        Func<Exception, int>? onFailure = null)
    {
        EnsureBridgeLoaded(plan.BridgePath);

        string dir = plan.MountRoot;
        Directory.CreateDirectory(dir);
        try { File.SetAttributes(dir, File.GetAttributes(dir) | FileAttributes.NotContentIndexed); } catch { }
        int hrReg = chrix_cf_register(dir, "Chrix Linux", "1.0");
        if (hrReg != 0) throw new IOException($"CfRegisterSyncRoot failed: 0x{hrReg:x8}");

        var pathLocks = new ConcurrentDictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);
        var fswTimers = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var lastUploadedSha = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var workQueue = new BlockingCollection<Action>(new ConcurrentQueue<Action>());

        void SyncLocal(string fullPath, string rel, string source)
        {
            if (cancel.IsCancellationRequested) return;
            var gate = pathLocks.GetOrAdd(rel, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                if (!Directory.Exists(fullPath) && !File.Exists(fullPath)) return;
                if (File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint)) return;
                if (Directory.Exists(fullPath))
                {
                    if (chrix_cf_get_sync_state(fullPath, out int isPh, out int inSync) == 0 && isPh == 1 && inSync == 1) return;
                    fs.Mkdir(rel);
                    chrix_cf_mark_in_sync(fullPath, "chrix:" + rel, DateTime.UtcNow.ToFileTimeUtc());
                    if (verbose) Console.Error.WriteLine($"[cf:{source}] MKDIR '{rel}'");
                    return;
                }
                if (chrix_cf_get_sync_state(fullPath, out int placeholder, out int synced) == 0 && placeholder == 1 && synced == 1) return;
                byte[]? data = ReadLocalWithRetry(fullPath, GuestWorkspaceClient.MaxHydrate);
                if (data == null) return;
                string sha = Convert.ToHexStringLower(SHA256.HashData(data));
                if (lastUploadedSha.TryGetValue(rel, out string? prev) && prev == sha
                    && chrix_cf_get_sync_state(fullPath, out int ph2, out int sy2) == 0 && ph2 == 1 && sy2 == 1)
                    return;
                fs.Write(rel, data);
                chrix_cf_mark_in_sync(fullPath, "chrix:" + rel, DateTime.UtcNow.ToFileTimeUtc());
                lastUploadedSha[rel] = sha;
                if (verbose) Console.Error.WriteLine($"[cf:{source}] WRITE '{rel}' ({data.Length} B)");
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[cf:{source}] sync error '{rel}': {ex.GetBaseException().Message}");
            }
            finally
            {
                gate.Release();
            }
        }

        string? TryRel(string fullPath)
        {
            string rel = Path.GetRelativePath(dir, fullPath).Replace('\\', '/');
            if (string.IsNullOrEmpty(rel) || rel == "." || rel == ".." || rel.StartsWith("../", StringComparison.Ordinal)) return null;
            return rel;
        }

        var worker = Task.Run(() =>
        {
            foreach (var action in workQueue.GetConsumingEnumerable())
            {
                try { action(); }
                catch (Exception ex) { Console.Error.WriteLine("[cf] sync error: " + ex.GetBaseException().Message); }
            }
        });

        var fswPump = Task.Run(() =>
        {
            while (!cancel.IsCancellationRequested && !workQueue.IsAddingCompleted)
            {
                long now = Environment.TickCount64;
                foreach (var kv in fswTimers.ToArray())
                {
                    if (now >= kv.Value && fswTimers.TryRemove(kv.Key, out _) && !workQueue.IsAddingCompleted)
                    {
                        if (TryRel(kv.Key) is { } r)
                            workQueue.Add(() => SyncLocal(kv.Key, r, "fsw"));
                    }
                }
                Thread.Sleep(50);
            }
        });

        CfFetchDirDelegate onFetchDir = (rel, dirCtx) =>
        {
            try
            {
                var items = fs.List(rel ?? "");
                if (verbose) Console.Error.WriteLine($"[cf] LIST '{rel}' -> {items.Count}");
                foreach (var it in items)
                {
                    string id = string.IsNullOrEmpty(rel) ? it.Name : $"{rel}/{it.Name}";
                    chrix_cf_add_dir_entry(dirCtx, it.Name, it.IsDir ? 1 : 0, it.Size, it.MtimeFileTime, "chrix:" + id);
                }
                return 0;
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[cf] LIST '{rel}' err: {ex.GetBaseException().Message}");
                return -1;
            }
        };

        CfFetchDataDelegate onFetchData = (rel, offset, length, dataCtx) =>
        {
            try
            {
                long size = fs.StatFile(rel ?? "").Size;
                long start = offset & ~4095L;
                long end = Math.Min(size, (offset + Math.Max(length, 0) + 4095) & ~4095L);
                if (end <= start) { start = 0; end = size; }
                if (end - start > GuestWorkspaceClient.MaxHydrate) throw new IOException("hydrate window too large");
                byte[] window = fs.ReadRange(rel ?? "", start, end - start);
                var pinned = GCHandle.Alloc(window, GCHandleType.Pinned);
                try
                {
                    int hr = chrix_cf_transfer_data(dataCtx, pinned.AddrOfPinnedObject(), start, window.Length);
                    if (verbose) Console.Error.WriteLine($"[cf] READ '{rel}' len={window.Length} hr=0x{hr:x8}");
                    return hr == 0 ? 0 : -1;
                }
                finally { pinned.Free(); }
            }
            catch (Exception ex)
            {
                if (onFailure != null) _ = onFailure(ex);
                Console.Error.WriteLine($"[cf] READ '{rel}' err: {ex.GetBaseException().Message}");
                return -1;
            }
        };

        CfNotifyPathDelegate onClose = (rel, flags) =>
        {
            if (string.IsNullOrEmpty(rel) || workQueue.IsAddingCompleted) return;
            string full = Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar));
            fswTimers.TryRemove(full, out _);
            workQueue.Add(() => SyncLocal(full, rel, "close"));
        };

        CfAckPathDelegate onDelete = (rel, flags) =>
        {
            if (string.IsNullOrEmpty(rel)) return -1;
            string full = Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar));
            fswTimers.TryRemove(full, out _);
            lastUploadedSha.TryRemove(rel, out _);
            var gate = pathLocks.GetOrAdd(rel, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                fs.Delete(rel);
                if (verbose) Console.Error.WriteLine($"[cf] DELETE '{rel}'");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[cf] DELETE veto '{rel}': {ex.GetBaseException().Message}");
                return -1;
            }
            finally { gate.Release(); }
        };

        CfAckRenameDelegate onRename = (oldRel, newRel, flags) =>
        {
            if (verbose) Console.Error.WriteLine($"[cf] RENAME enter '{oldRel}' -> '{newRel}' flags=0x{flags:x}");
            if (string.IsNullOrEmpty(oldRel) || string.IsNullOrEmpty(newRel)) return -1;
            string oldFull = Path.Combine(dir, oldRel.Replace('/', Path.DirectorySeparatorChar));
            fswTimers.TryRemove(oldFull, out _);
            lastUploadedSha.TryRemove(oldRel, out _);
            lastUploadedSha.TryRemove(newRel, out _);
            var gate = pathLocks.GetOrAdd(oldRel, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                fs.Rename(oldRel, newRel);
                if (verbose) Console.Error.WriteLine($"[cf] RENAME '{oldRel}' -> '{newRel}'");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[cf] RENAME veto '{oldRel}' -> '{newRel}': {ex.GetBaseException().Message}");
                return -1;
            }
            finally { gate.Release(); }
        };

        int hrConn = chrix_cf_connect(dir, onFetchDir, onFetchData, onClose, onDelete, onRename, out nint handle);
        if (hrConn != 0)
        {
            chrix_cf_unregister(dir);
            workQueue.CompleteAdding();
            throw new IOException($"CfConnectSyncRoot failed: 0x{hrConn:x8}");
        }

        using var watcher = new FileSystemWatcher(dir)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
            EnableRaisingEvents = true,
        };
        void BumpFsw(string full)
        {
            if (!cancel.IsCancellationRequested && TryRel(full) != null)
                fswTimers[full] = Environment.TickCount64 + 80;
        }
        watcher.Created += (_, e) => BumpFsw(e.FullPath);
        watcher.Changed += (_, e) => BumpFsw(e.FullPath);
        watcher.Renamed += (_, e) => BumpFsw(e.FullPath);

        try
        {
            onReady(dir);
            cancel.WaitHandle.WaitOne();
            Thread.Sleep(150);
            return 0;
        }
        finally
        {
            chrix_cf_disconnect(handle);
            chrix_cf_unregister(dir);
            workQueue.CompleteAdding();
            try { worker.Wait(3000); } catch { }
            try { fswPump.Wait(1000); } catch { }
            workQueue.Dispose();
            GC.KeepAlive(onFetchDir); GC.KeepAlive(onFetchData); GC.KeepAlive(onClose); GC.KeepAlive(onDelete); GC.KeepAlive(onRename);
        }
    }
}
