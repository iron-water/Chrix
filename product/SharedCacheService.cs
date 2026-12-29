// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal sealed record SharedArtifact(string Kind, string Name, string Architecture, string Sha256, long Bytes, string RelativePath, string PublishedUtc);
internal sealed record SharedCacheManifest(int Version, string Root, string UpdatedUtc, List<SharedArtifact> Artifacts);

internal sealed record WarmClaimResult(
    nint WorkerWaitHandle,
    uint WorkerPid,
    ulong AppliedAffinity,
    uint AppliedPriority,
    uint WorkerElevated,
    uint AppliedIoPriority,
    uint WorkingSetBoosted)
{
    // Numeric values in the Worker's table, not handles owned by this process.
    internal ulong[]? DataHandles { get; init; }
}

internal static partial class SharedCacheService
{
    static readonly string[] ValidKinds = ["image", "aot", "range", "template"];
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    [StructLayout(LayoutKind.Sequential)]
    struct ByHandleFileInfo
    {
        internal uint Attributes;
        internal uint CreateLow, CreateHigh;
        internal uint AccessLow, AccessHigh;
        internal uint WriteLow, WriteHigh;
        internal uint VolumeSerial;
        internal uint SizeHigh, SizeLow;
        internal uint NumberOfLinks;
        internal uint IndexHigh, IndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Win32MemoryRangeEntry
    {
        internal nint VirtualAddress;
        internal nuint NumberOfBytes;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint sa, uint creation, uint flags, nint template);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInfo info);

    [StructLayout(LayoutKind.Sequential)]
    struct FileIdentity
    {
        internal ulong Volume, Low, High;
        internal readonly string Key => $"{Volume:x16}{Low:x16}{High:x16}";
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out FileIdentity identity, uint size);

    static string? FileKey(SafeFileHandle handle) =>
        GetFileInformationByHandleEx(handle, 18 /* FileIdInfo */, out var id, 24) && id.Volume != 0 && (id.Low | id.High) != 0 ? id.Key : null;

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientPid);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool PrefetchVirtualMemory(nint hProcess, nuint numberOfEntries, [In] Win32MemoryRangeEntry[] virtualAddresses, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern nint MapViewOfFile(SafeMemoryMappedFileHandle hMap, uint desiredAccess, uint offsetHigh, uint offsetLow, nuint bytesToMap);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool UnmapViewOfFile(nint addr);

    sealed class PinnedDigestEntry : IDisposable
    {
        internal readonly SafeFileHandle PinHandle;
        internal readonly ByHandleFileInfo Info;
        internal readonly string Sha256;
        internal readonly string FileId;
        internal long LastHitTicks;

        internal PinnedDigestEntry(SafeFileHandle h, ByHandleFileInfo info, string sha256, string fileId)
        {
            PinHandle = h;
            Info = info;
            Sha256 = sha256;
            FileId = fileId;
            LastHitTicks = Environment.TickCount64;
        }

        internal bool Matches(in ByHandleFileInfo cur) =>
            cur.VolumeSerial == Info.VolumeSerial
            && cur.IndexHigh == Info.IndexHigh
            && cur.IndexLow == Info.IndexLow
            && cur.CreateLow == Info.CreateLow
            && cur.CreateHigh == Info.CreateHigh
            && cur.WriteLow == Info.WriteLow
            && cur.WriteHigh == Info.WriteHigh
            && cur.SizeHigh == Info.SizeHigh
            && cur.SizeLow == Info.SizeLow
            && cur.NumberOfLinks == 1
            && (cur.Attributes & (uint)FileAttributes.ReparsePoint) == 0
            && (cur.Attributes & (uint)FileAttributes.Directory) == 0;

        public void Dispose() => PinHandle.Dispose();
    }

    const int MaxPinnedEntries = 64;
    static readonly ConcurrentDictionary<string, PinnedDigestEntry> PinnedDigests = new(StringComparer.OrdinalIgnoreCase);
    static readonly object PinGate = new();
    static long s_pinHits, s_pinMisses;

    // Only catalogued immutable files may keep a write-denying handle across
    // client calls. Ad-hoc verify-file requests still get a real SHA-256 check.
    static bool KnownAsset(string path, string expected)
    {
        foreach (string arch in new[] { "amd64", "arm64" })
        {
            try
            {
                var assets = Workspace.ReadAssets(arch);
                bool Matches(string file, string hash) => expected.Equals(hash, StringComparison.OrdinalIgnoreCase)
                    && Workspace.Asset(assets, file).Equals(path, StringComparison.OrdinalIgnoreCase);
                if (Matches(assets.Root, assets.RootSha) || Matches(assets.Initrd, assets.InitrdSha)
                    || Matches(assets.Blank, assets.BlankSha)) return true;
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or ArgumentException) { }
        }
        return false;
    }

    static void ExpirePins(long now)
    {
        lock (PinGate)
            foreach (var kv in PinnedDigests)
                if (now - kv.Value.LastHitTicks >= 120_000 && PinnedDigests.TryRemove(kv.Key, out var entry))
                    entry.Dispose();
    }

    // The same open file object supplies access control, identity and bytes.
    // A pin denies writes, permits deletion, and is never indexed by path alone.
    static bool TryGetOrPinDigest(string fullPath, string expected, out string sha256, out bool cacheHit,
        out bool pinned, out string? fileId, NamedPipeServerStream? pipe = null, bool published = false)
    {
        sha256 = "";
        cacheHit = pinned = false;
        fileId = null;
        if (!OperatingSystem.IsWindows())
        {
            if (!File.Exists(fullPath)) return false;
            sha256 = Program.Hash(fullPath);
            return true;
        }
        SafeFileHandle? pin = null;
        try
        {
            void Open() => pin = CreateFileW(fullPath, 0x80000000u /* GENERIC_READ */, 5 /* share read/delete */,
                0, 3 /* existing */, 0x00200000u | 0x08000000u /* no follow, sequential */, 0);
            if (pipe == null) Open(); else pipe.RunAsClient(Open);
            if (pin == null || pin.IsInvalid || !GetFileInformationByHandle(pin, out var info)
                || (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0
                || info.NumberOfLinks != 1) return false;
            fileId = FileKey(pin);
            lock (PinGate)
            {
                if (PinnedDigests.TryGetValue(fullPath, out var existing))
                {
                    if (existing.FileId == fileId && existing.Matches(in info))
                    {
                        sha256 = existing.Sha256;
                        if (sha256.Equals(expected, StringComparison.OrdinalIgnoreCase))
                        {
                            existing.LastHitTicks = Environment.TickCount64;
                            pinned = true;
                        }
                        Interlocked.Increment(ref s_pinHits);
                        cacheHit = true;
                        return true;
                    }
                    if (PinnedDigests.TryRemove(fullPath, out var replaced)) replaced.Dispose();
                }
            }
            long length = ((long)info.SizeHigh << 32) | info.SizeLow;
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[1 << 20];
            for (long offset = 0; offset < length; )
            {
                int read = RandomAccess.Read(pin, buffer.AsSpan(0, (int)Math.Min(buffer.Length, length - offset)), offset);
                if (read == 0) return false;
                hasher.AppendData(buffer, 0, read);
                offset += read;
            }
            sha256 = Convert.ToHexStringLower(hasher.GetHashAndReset());
            Interlocked.Increment(ref s_pinMisses);
            if (fileId == null || !sha256.Equals(expected, StringComparison.OrdinalIgnoreCase)
                || !(published || KnownAsset(fullPath, expected))) return true;

            var entry = new PinnedDigestEntry(pin, info, sha256, fileId);
            lock (PinGate)
            {
                if (PinnedDigests.TryRemove(fullPath, out var prev)) prev.Dispose();
                if (PinnedDigests.Count >= MaxPinnedEntries)
                {
                    var oldest = PinnedDigests.MinBy(kv => kv.Value.LastHitTicks);
                    if (PinnedDigests.TryRemove(oldest.Key, out var evicted)) evicted.Dispose();
                }
                PinnedDigests[fullPath] = entry;
                pin = null; // ownership transferred under PinGate
            }
            pinned = true;
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException) { return false; }
        finally { pin?.Dispose(); }
    }

    internal static void ClearPins()
    {
        lock (PinGate)
        {
            foreach (var kv in PinnedDigests.ToArray())
            {
                if (PinnedDigests.TryRemove(kv.Key, out var e)) e.Dispose();
            }
        }
    }

    static object WarmPublishedArtifacts(string root, string? kindFilter = null, string? nameFilter = null)
    {
        var m = LoadManifest(root);
        int warmed = 0;
        long bytesWarmed = 0;
        var warmedItems = new List<object>();
        foreach (var a in m.Artifacts)
        {
            if (!string.IsNullOrWhiteSpace(kindFilter) && !a.Kind.Equals(kindFilter, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrWhiteSpace(nameFilter) && !a.Name.Equals(nameFilter, StringComparison.OrdinalIgnoreCase)) continue;
            string full = Path.GetFullPath(Path.Combine(root, a.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
            if (!TryGetOrPinDigest(full, a.Sha256, out string sha, out _, out _, out _, published: true) || !sha.Equals(a.Sha256, StringComparison.OrdinalIgnoreCase)) continue;
            if (!OperatingSystem.IsWindows()) continue;
            try
            {
                long len = new FileInfo(full).Length;
                if (len <= 0) continue;
                using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                using var mmf = MemoryMappedFile.CreateFromFile(fs, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: false);
                const long chunkBytes = 64L << 20;
                const uint fileMapRead = 0x0004u;
                for (long off = 0; off < len; off += chunkBytes)
                {
                    nuint take = (nuint)Math.Min(chunkBytes, len - off);
                    nint view = MapViewOfFile(mmf.SafeMemoryMappedFileHandle, fileMapRead, (uint)(off >> 32), (uint)off, take);
                    if (view == 0) break;
                    try
                    {
                        var ranges = new[] { new Win32MemoryRangeEntry { VirtualAddress = view, NumberOfBytes = take } };
                        PrefetchVirtualMemory(GetCurrentProcess(), 1, ranges, 0);
                    }
                    finally { UnmapViewOfFile(view); }
                }
                warmed++;
                bytesWarmed += len;
                warmedItems.Add(new { a.Kind, a.Name, a.Architecture, bytes = len });
            }
            catch { }
        }
        return new { ok = true, readOnly = true, warmedCount = warmed, warmedBytes = bytesWarmed, items = warmedItems };
    }

    static string ManifestPath(string root) => Path.Combine(root, "manifest.json");
    static string CleanName(string s)
    {
        if (!Regex.IsMatch(s, "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("invalid artifact name: " + s);
        return s;
    }

    static string CleanKind(string k)
    {
        string low = k.ToLowerInvariant();
        if (!ValidKinds.Contains(low)) throw new ArgumentException("kind must be image|aot|range|template");
        return low;
    }

    static SharedCacheManifest LoadManifest(string root)
    {
        string p = ManifestPath(root);
        if (!File.Exists(p)) return new SharedCacheManifest(1, Path.GetFullPath(root), DateTime.UtcNow.ToString("O"), []);
        return JsonSerializer.Deserialize<SharedCacheManifest>(File.ReadAllBytes(p))
            ?? throw new InvalidDataException("corrupt shared cache manifest");
    }

    static void SaveManifest(string root, SharedCacheManifest m)
    {
        string p = ManifestPath(root);
        string tmp = p + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(m, Json));
            File.Move(tmp, p, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    static void ApplyReadOnlySharedAcl(string path, bool isDir)
    {
        var (elevated, _) = HostCapabilities.QueryElevation();
        if (!elevated) return; // Non-elevated test roots keep ordinary user ownership without failing.
        string grantArgs = isDir
            ? "\"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" \"*S-1-5-32-545:(OI)(CI)RX\" \"*S-1-15-2-1:(OI)(CI)RX\""
            : "\"*S-1-5-18:F\" \"*S-1-5-32-544:F\" \"*S-1-5-32-545:RX\" \"*S-1-15-2-1:RX\"";
        var si = new ProcessStartInfo("icacls.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            Arguments = $"\"{path}\" /inheritance:r /grant:r {grantArgs}"
        };
        using var p = Process.Start(si);
        p?.WaitForExit(15000);
    }

    internal static object Init(string? rootOverride = null)
    {
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        Directory.CreateDirectory(root);
        foreach (string k in ValidKinds) Directory.CreateDirectory(Path.Combine(root, k));
        var m = LoadManifest(root) with { Root = root, UpdatedUtc = DateTime.UtcNow.ToString("O") };
        SaveManifest(root, m);
        ApplyReadOnlySharedAcl(root, isDir: true);
        return new { initialized = true, root, readOnlyDistribution = true, artifactCount = m.Artifacts.Count };
    }

    internal static object Publish(string kind, string name, string sourcePath, string arch = "amd64", string? rootOverride = null)
    {
        string k = CleanKind(kind);
        string n = CleanName(name);
        if (arch is not ("amd64" or "arm64")) throw new ArgumentException("arch must be amd64 or arm64");
        string src = Path.GetFullPath(sourcePath);
        if (!File.Exists(src) || File.GetAttributes(src).HasFlag(FileAttributes.ReparsePoint))
            throw new FileNotFoundException("regular source artifact required", src);

        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        Directory.CreateDirectory(Path.Combine(root, k));
        string sha = Program.Hash(src);
        string ext = Path.GetExtension(src);
        if (string.IsNullOrEmpty(ext)) ext = ".bin";
        string rel = Path.Combine(k, $"{n}-{sha[..16]}{ext}");
        string dst = Path.Combine(root, rel);

        if (!File.Exists(dst) || Program.Hash(dst) != sha)
        {
            string tmp = dst + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                File.Copy(src, tmp, true);
                if (Program.Hash(tmp) != sha) throw new IOException("artifact changed during copy");
                File.Move(tmp, dst, true);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        File.SetAttributes(dst, FileAttributes.ReadOnly);
        ApplyReadOnlySharedAcl(dst, isDir: false);

        var m = LoadManifest(root);
        m.Artifacts.RemoveAll(a => a.Kind == k && a.Name.Equals(n, StringComparison.OrdinalIgnoreCase) && a.Architecture == arch);
        var entry = new SharedArtifact(k, n, arch, sha, new FileInfo(dst).Length, rel.Replace('\\', '/'), DateTime.UtcNow.ToString("O"));
        m.Artifacts.Add(entry);
        SaveManifest(root, m with { Root = root, UpdatedUtc = DateTime.UtcNow.ToString("O") });
        return new { published = true, root, artifact = entry, fullPath = dst };
    }

    static async ValueTask<byte[]> ReadFrameAsync(Stream s, CancellationToken cancellation)
    {
        byte[] hdr = new byte[4];
        await s.ReadExactlyAsync(hdr, cancellation).ConfigureAwait(false);
        int len = BinaryPrimitives.ReadInt32LittleEndian(hdr);
        if (len is < 1 or > 65536) throw new IOException("bad cache frame");
        byte[] body = new byte[len];
        await s.ReadExactlyAsync(body, cancellation).ConfigureAwait(false);
        return body;
    }

    static void WriteFrame(Stream s, byte[] payload)
    {
        byte[] hdr = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(hdr, payload.Length);
        s.Write(hdr);
        s.Write(payload);
        s.Flush();
    }

    internal static bool TryVerifyFileForClient(string rawPath, string expected, NamedPipeServerStream? pipeServer,
        out bool matched, out bool cached, out bool pinned, out string? fileId, out string? error)
    {
        matched = cached = pinned = false;
        error = fileId = null;
        if (string.IsNullOrWhiteSpace(rawPath) || !Path.IsPathFullyQualified(rawPath)
            || expected.Length != 64 || !expected.All(char.IsAsciiHexDigit)
            || (OperatingSystem.IsWindows() && (rawPath.Length < 3 || !char.IsAsciiLetter(rawPath[0])
                || rawPath[1] != ':' || rawPath.AsSpan(2).Contains(':'))))
        {
            error = "invalid verify-file request";
            return false;
        }
        string full = Path.GetFullPath(rawPath);
        // Never pin mutable VM overlay disks; only immutable assets/templates/kernels.
        if (Path.GetFileName(full).Equals("overlay.ext4", StringComparison.OrdinalIgnoreCase))
        {
            error = "mutable overlay disks are not eligible for digest pinning";
            return false;
        }
        if (!TryGetOrPinDigest(full, expected, out string actualSha, out cached, out pinned, out fileId, pipeServer))
        {
            error = "file missing, reparse point, or multi-linked";
            return false;
        }
        matched = actualSha.Equals(expected, StringComparison.OrdinalIgnoreCase);
        return true;
    }

    internal static object HandleReadOnlyRequest(string root, JsonElement req, NamedPipeServerStream? pipeServer = null, WarmWorkerPool? warmPool = null)
    {
        string op = req.TryGetProperty("op", out var opEl) ? (opEl.GetString() ?? "") : "";
        // Warm claims and verification are independent of the optional artifact
        // manifest. A corrupt or absent manual cache must not break a standby.
        if (op == "status")
        {
            var m = LoadManifest(root);
            long totalBytes = m.Artifacts.Sum(a => a.Bytes);
            return new
            {
                ok = true,
                readOnly = true,
                root,
                service = HostCapabilities.DefaultCacheServiceName,
                artifactCount = m.Artifacts.Count,
                totalBytes,
                pinnedDigests = PinnedDigests.Count,
                pinHits = Volatile.Read(ref s_pinHits),
                pinMisses = Volatile.Read(ref s_pinMisses),
                warmPoolTarget = warmPool?.TargetSize ?? 0,
                warmPoolReady = warmPool?.ReadyCount ?? 0,
                warmPoolActive = warmPool?.ActiveClaimedCount ?? 0,
                warmPoolTotalClaimed = warmPool?.TotalClaimed ?? 0,
                warmPoolLiveClaimed = warmPool?.LiveClaimed ?? 0,
                warmPoolTotalSpawned = warmPool?.TotalSpawned ?? 0,
                warmPoolSpawnFailures = warmPool?.SpawnFailures ?? 0,
                warmPoolRetirement = warmPool?.RetirementStatus(),
                updatedUtc = m.UpdatedUtc
            };
        }
        if (op == "list")
        {
            return new { ok = true, readOnly = true, root, artifacts = LoadManifest(root).Artifacts };
        }
        if (op == "resolve")
        {
            string kind = CleanKind(req.GetProperty("kind").GetString() ?? "");
            string query = req.GetProperty("query").GetString() ?? "";
            string? arch = req.TryGetProperty("arch", out var aEl) ? aEl.GetString() : null;
            var hit = LoadManifest(root).Artifacts.FirstOrDefault(a =>
                a.Kind == kind
                && (string.IsNullOrEmpty(arch) || a.Architecture == arch)
                && (a.Name.Equals(query, StringComparison.OrdinalIgnoreCase) || a.Sha256.Equals(query, StringComparison.OrdinalIgnoreCase)));
            if (hit == null) return new { ok = false, error = "artifact not found" };
            string full = Path.GetFullPath(Path.Combine(root, hit.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return new { ok = false, error = "path escape rejected" };
            if (!File.Exists(full) || File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
                return new { ok = false, error = "artifact missing or reparse point" };
            // Verify on-disk integrity using kernel-pinned write-denied handle (O(1) on repeat calls, zero rehash).
            if (!TryGetOrPinDigest(full, hit.Sha256, out string actualSha, out bool cached, out _, out _, published: true) || !actualSha.Equals(hit.Sha256, StringComparison.OrdinalIgnoreCase))
                return new { ok = false, error = "artifact digest mismatch on disk" };
            return new { ok = true, readOnly = true, cached, artifact = hit, fullPath = full };
        }
        if (op == "verify-file")
        {
            string rawPath = req.TryGetProperty("path", out var pEl) ? (pEl.GetString() ?? "") : "";
            string expected = req.TryGetProperty("expectedSha256", out var sEl) ? (sEl.GetString() ?? "") : "";
            if (!TryVerifyFileForClient(rawPath, expected, pipeServer, out bool matched, out bool cached,
                out bool pinned, out string? fileId, out string? err)) return new { ok = false, error = err };
            return new { ok = true, readOnly = true, matched, cached, pinned, fileId };
        }
        if (op == "warm")
        {
            string? kind = req.TryGetProperty("kind", out var kEl) && kEl.ValueKind == JsonValueKind.String ? kEl.GetString() : null;
            string? name = req.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : null;
            return WarmPublishedArtifacts(root, kind, name);
        }
        if (op is "claim-warm" or LiveWarmPeer.Operation or "release-warm")
        {
            if (warmPool == null || pipeServer == null)
                return new { ok = false, error = "warm standby pool not active" };
            if (!GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out uint clientPid) || clientPid == 0)
                return new { ok = false, error = "could not identify claiming broker process" };
            if (req.TryGetProperty("brokerPid", out var bpEl) && bpEl.GetUInt32() != clientPid)
                return new { ok = false, error = "broker PID mismatch" };
            return op is "claim-warm" or LiveWarmPeer.Operation
                ? warmPool.HandleClaim(clientPid, req, pipeServer)
                : warmPool.HandleRelease(req.GetProperty("workerPid").GetUInt32(), clientPid);
        }
        // Strictly reject any write/mutate/delete opcode over IPC: the cache service is read-only infrastructure.
        return new { ok = false, error = $"operation '{op}' rejected: shared cache pipe is strictly read-only" };
    }

    internal static int ServeForeground(string? rootOverride, string? pipeNameOverride, CancellationToken cancel, int warmPoolCount = 0, string? warmRuntime = null, string? warmAot = null, bool warmCacheOnStart = false)
    {
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        var (elevated, _) = HostCapabilities.QueryElevation();
        // A manually named pool must not join another owner's listener. Keep
        // the Windows service's read-only cache separate from standby IPC.
        bool standby = warmPoolCount > 0 || pipe.Equals(ResidentPipe, StringComparison.OrdinalIgnoreCase);
        NamedPipeServerStream Listen(bool first) => standby ? DaemonServer.Listen(pipe, first) :
            new NamedPipeServerStream(pipe, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | (elevated ? PipeOptions.None : PipeOptions.CurrentUserOnly)
                    | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None));
        using var listener = Listen(true);
        if (!Directory.Exists(root)) Init(root);
        WarmWorkerPool? warmPool = null;
        if (warmPoolCount > 0)
        {
            string rt = Path.GetFullPath(warmRuntime ?? Program.Runtime);
            string? aot = string.IsNullOrWhiteSpace(warmAot) ? null : Path.GetFullPath(warmAot);
            string? stageRoot = ResolveConfiguredStageRoot();
            warmPool = new WarmWorkerPool(rt, 62u, warmPoolCount, aot, allowElevated: elevated, stageRoot: stageRoot);
        }
        if (warmCacheOnStart)
        {
            _ = Task.Run(() => { try { WarmPublishedArtifacts(root); } catch { } });
        }

        try
        {
            Console.WriteLine(JsonSerializer.Serialize(new { serving = true, readOnly = true, pipe, root, elevated, warmPool = warmPoolCount }, Json));
            Console.Out.Flush();
            ServeClients(listener, Listen, root, warmPool, resident: false, cancel).GetAwaiter().GetResult();
        }
        finally
        {
            warmPool?.Dispose();
            ClearPins();
        }
        return 0;
    }

    internal static string? ResolveConfiguredStageRoot()
    {
        string? explicitEnv = Environment.GetEnvironmentVariable("CHRIX_STAGE_ROOT");
        if (!string.IsNullOrWhiteSpace(explicitEnv) && Directory.Exists(explicitEnv))
            return Path.GetFullPath(explicitEnv);
        // Respect tests that explicitly redirect TEMP/TMP to an isolated scratch root.
        string defaultTemp = Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp"));
        string curTemp = Path.GetFullPath(Path.GetTempPath().TrimEnd('\\', '/'));
        if (!string.Equals(curTemp, defaultTemp, StringComparison.OrdinalIgnoreCase))
            return null;
        string? stage = HostCapabilities.ReadAdminPrepStageRoot();
        if (!string.IsNullOrWhiteSpace(stage) && Directory.Exists(stage))
            return Path.GetFullPath(stage);
        return null;
    }

    // Returns true if the resident cache service confirmed an exact match (cache hit or newly pinned);
    // returns false if digest mismatched (throws InvalidDataException) or null if service is unreachable.
    internal static bool? TryFastVerifyFile(string path, string expectedSha256, string? pipeNameOverride = null,
        FileStream? openedFile = null)
    {
        if (string.Equals(Environment.GetEnvironmentVariable("CHRIX_VERIFY_STRICT"), "1", StringComparison.Ordinal))
            return null;
        try
        {
            string? configured = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE");
            string pipe = !string.IsNullOrEmpty(configured) ? configured :
                !WarmPoolDisabled && HostCapabilities.IsNamedPipeReachable(ResidentPipe) ? ResidentPipe : HostCapabilities.DefaultCachePipeName;
            if (!HostCapabilities.IsNamedPipeReachable(pipe)) return null;
            var rep = RequestPipe(new { op = "verify-file", path = Path.GetFullPath(path), expectedSha256 }, pipe, 15000,
                requirePeer: openedFile != null || !string.IsNullOrEmpty(configured));
            // An asset path can be atomically replaced while the broker serves
            // its already-open lower disk. Old peers lack a 128-bit file ID, so
            // the caller hashes its own stream for those and on object mismatch.
            if (openedFile != null && (!rep.TryGetProperty("fileId", out var id) || id.GetString() is not string key
                || FileKey(openedFile.SafeFileHandle) != key)) return null;
            if (rep.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rep.TryGetProperty("matched", out var m))
                return m.GetBoolean();
        }
        catch { }
        return null;
    }

    // Optional hint only. Bad shape, a legacy peer, or any failed duplication
    // leaves the original pipe RPC in place, never another activation attempt.
    internal static bool ValidDataHandles(ulong[]? handles) => handles is [var section, var request, var response]
        && section != request && section != response && request != response
        && handles.All(h => h is > 0 and <= int.MaxValue && (h & 3) == 0);

    internal static ulong[]? ReadDataHandles(JsonElement frame)
    {
        if (!frame.TryGetProperty("dataHandles", out var values) || values.ValueKind != JsonValueKind.Array
            || values.GetArrayLength() != 3) return null;
        var handles = new ulong[3];
        for (int i = 0; i < handles.Length; ++i)
            if (values[i].ValueKind != JsonValueKind.Number || !values[i].TryGetUInt64(out handles[i])) return null;
        return ValidDataHandles(handles) ? handles : null;
    }

    internal static WarmClaimResult? TryClaimWarmWorker(
        string runtimeDir, string? aotPath, uint machine, uint ram,
        string digest, string cmdline, string mode, string epoch,
        nint cin, nint cout, nint req, nint rsp, nint initrd, nint ramSection,
        ulong affinityMask, uint priorityClass, uint cpuRateCapPct, uint ioPriority, uint memPriority, uint flags,
        string? pipeNameOverride = null, nint netWake = 0, nint initrdSection = 0, uint initrdSize = 0, bool liveChild = false,
        ulong[]? dataHandles = null)
    {
        using var timing = liveChild ? LiveTiming.Start("poolClaim") : null;
        if (WarmPoolDisabled) return null;
        bool liveSent = false;
        try
        {
            string pipe = pipeNameOverride ?? WarmPipeName;
            if (!HostCapabilities.IsNamedPipeReachable(pipe)) return null;
            timing?.Step("reachable");
            bool wantData = !liveChild && ValidDataHandles(dataHandles);
            var rep = RequestPipe(new
            {
                op = liveChild ? LiveWarmPeer.Operation : "claim-warm",
                dataHandles = wantData ? dataHandles : null,
                brokerPid = (uint)Environment.ProcessId,
                runtime = Path.GetFullPath(runtimeDir),
                aotPath = string.IsNullOrWhiteSpace(aotPath) ? null : Path.GetFullPath(aotPath),
                machine,
                ram,
                digest,
                cmdline,
                mode,
                epoch,
                cin = (ulong)cin,
                cout = (ulong)cout,
                req = (ulong)req,
                rsp = (ulong)rsp,
                initrd = initrdSection != 0 ? 0UL : (ulong)initrd,
                initrdSection = (ulong)initrdSection,
                initrdSize = initrdSection != 0 ? initrdSize : 0u,
                ramSection = (ulong)ramSection,
                affinityMask,
                priorityClass,
                cpuRateCapPct,
                ioPriority,
                memPriority,
                flags,
                netWake = (ulong)netWake
            }, pipe, 1500, requirePeer: true, liveConnected: liveChild ? () => liveSent = true : null);
            timing?.Step("claimRpc");
            if (liveChild && rep.TryGetProperty("activated", out var activated) && activated.GetBoolean())
                throw new IOException("live standby transfer aborted");
            if (rep.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rep.TryGetProperty("claimed", out var cl) && cl.GetBoolean())
            {
                nint raw = (nint)rep.GetProperty("workerWaitHandle").GetUInt64();
                using var received = new SafeProcessHandle(raw, ownsHandle: true);
                var result = new WarmClaimResult(
                    WorkerWaitHandle: raw,
                    WorkerPid: rep.GetProperty("workerPid").GetUInt32(),
                    AppliedAffinity: rep.GetProperty("appliedAffinity").GetUInt64(),
                    AppliedPriority: rep.GetProperty("appliedPriority").GetUInt32(),
                    WorkerElevated: rep.GetProperty("workerElevated").GetUInt32(),
                    AppliedIoPriority: rep.GetProperty("appliedIoPriority").GetUInt32(),
                    WorkingSetBoosted: rep.GetProperty("workingSetBoosted").GetUInt32())
                {
                    DataHandles = wantData ? ReadDataHandles(rep) : null
                };
                if (liveChild && (!rep.GetProperty("liveChild").GetBoolean() || rep.GetProperty("leaseEpoch").GetString() != epoch
                    || result.WorkerElevated != 0 || !LiveWarmPeer.Matches(received, result.WorkerPid)))
                    throw new IOException("live standby identity mismatch");
                timing?.Step("workerVerified");
                received.SetHandleAsInvalid(); // sole owner becomes Broker.Run
                return result;
            }
        }
        catch (Exception ex) when (liveSent)
        {
            throw new IOException("live standby response lost after dispatch", ex);
        }
        catch { }
        return null;
    }

    internal static void TryReleaseWarmWorker(uint workerPid, string? pipeNameOverride = null)
    {
        try
        {
            string pipe = pipeNameOverride ?? WarmPipeName;
            if (HostCapabilities.IsNamedPipeReachable(pipe))
                _ = RequestPipe(new { op = "release-warm", workerPid }, pipe, 1000, requirePeer: true);
        }
        catch { }
    }

    internal static object Warm(string? kind, string? name, string? rootOverride, string? pipeNameOverride)
    {
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        if (HostCapabilities.IsNamedPipeReachable(pipe))
            return new { transport = "named-pipe", pipe, reply = RequestPipe(new { op = "warm", kind, name }, pipe, 60000) };
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        return new { transport = "local", root, reply = WarmPublishedArtifacts(root, kind, name) };
    }

    internal static JsonElement RequestPipe(object request, string? pipeNameOverride = null, int timeoutMs = 2000, bool requirePeer = false, Action? liveConnected = null)
    {
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        requirePeer |= pipe.Equals(ResidentPipe, StringComparison.OrdinalIgnoreCase);
        using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut,
            requirePeer ? Chrix.Sdk.LocalPipePeer.Options : PipeOptions.Asynchronous);
        client.Connect(timeoutMs);
        using var liveServer = liveConnected == null ? null : LiveWarmPeer.VerifyPool(client);
        if (requirePeer && liveServer == null) Chrix.Sdk.LocalPipePeer.Verify(client);
        byte[] frame = JsonSerializer.SerializeToUtf8Bytes(request);
        liveConnected?.Invoke();
        WriteFrame(client, frame);
        // Do not time out an in-flight activation and launch a second guest
        // after ownership may have transferred. Broken pipes still signal EOF.
        byte[] reply = ReadFrameAsync(client, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        using var doc = JsonDocument.Parse(reply);
        return doc.RootElement.Clone();
    }

    internal static string? TryResolveReadOnlyArtifact(string kind, string query, string arch = "amd64", string? pipeNameOverride = null)
    {
        try
        {
            string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
            if (HostCapabilities.IsNamedPipeReachable(pipe))
            {
                var rep = RequestPipe(new { op = "resolve", kind, query, arch }, pipe, 2000);
                if (rep.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rep.TryGetProperty("fullPath", out var fp))
                {
                    string? p = fp.GetString();
                    if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
                }
            }
            string root = HostCapabilities.DefaultSharedCacheRoot;
            if (File.Exists(ManifestPath(root)))
            {
                using var doc = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(new { op = "resolve", kind, query, arch }));
                var resJson = JsonSerializer.SerializeToUtf8Bytes(HandleReadOnlyRequest(root, doc.RootElement));
                using var rd = JsonDocument.Parse(resJson);
                if (rd.RootElement.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rd.RootElement.TryGetProperty("fullPath", out var fp))
                    return fp.GetString();
            }
        }
        catch { }
        return null;
    }

    internal static object StatusOrList(string op, string? rootOverride, string? pipeNameOverride)
    {
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        if (op == "status" && pipeNameOverride == null && rootOverride == null && WarmPipeName == ResidentPipe
            && !WarmPoolDisabled && DaemonServer.Elevated && HostCapabilities.IsNamedPipeReachable(ResidentPipe))
            pipe = ResidentPipe;
        if (HostCapabilities.IsNamedPipeReachable(pipe))
        {
            return new { transport = "named-pipe", pipe, reply = RequestPipe(new { op }, pipe) };
        }
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        using var doc = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(new { op }));
        return new { transport = "local-manifest", pipe, serviceState = HostCapabilities.QueryServiceState(HostCapabilities.DefaultCacheServiceName), reply = HandleReadOnlyRequest(root, doc.RootElement) };
    }

    internal static object InstallOrUninstallService(bool install, string? rootOverride, string? pipeNameOverride)
    {
        var (elevated, _) = HostCapabilities.QueryElevation();
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        string pipe = pipeNameOverride ?? HostCapabilities.DefaultCachePipeName;
        string exe = Environment.ProcessPath ?? throw new IOException("missing executable path");
        if (!elevated)
            throw new UnauthorizedAccessException($"chrix admin-cache {(install ? "install-service" : "uninstall-service")} requires an Administrator session");
        if (install)
        {
            Init(root);
            string binPath = $"\"{exe}\" admin-cache --service-run --root \"{root}\" --pipe \"{pipe}\"";
            RunSc(["create", HostCapabilities.DefaultCacheServiceName, $"binPath= {binPath}", "start= auto", "DisplayName= Chrix Shared Read-Only Cache Service"]);
            RunSc(["start", HostCapabilities.DefaultCacheServiceName]);
            return new { installed = true, service = HostCapabilities.DefaultCacheServiceName, state = HostCapabilities.QueryServiceState(HostCapabilities.DefaultCacheServiceName), root, pipe };
        }
        else
        {
            try { RunSc(["stop", HostCapabilities.DefaultCacheServiceName]); } catch { }
            RunSc(["delete", HostCapabilities.DefaultCacheServiceName]);
            return new { uninstalled = true, service = HostCapabilities.DefaultCacheServiceName };
        }
    }

    static void RunSc(string[] args)
    {
        var si = new ProcessStartInfo("sc.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in args) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start sc.exe");
        string o = p.StandardOutput.ReadToEnd();
        string e = p.StandardError.ReadToEnd();
        p.WaitForExit(20000);
        if (p.ExitCode != 0) throw new IOException($"sc.exe failed ({p.ExitCode}): {e} {o}".Trim());
    }

    // Minimal Win32 Windows Service Control Manager dispatch (zero external packages, zero unsafe).
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void ServiceMainFn(uint argc, nint argv);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate uint ServiceCtrlHandlerExFn(uint control, uint eventType, nint eventData, nint context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct ServiceTableEntry { internal nint ServiceName; internal nint ServiceProc; }
    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatusWin { internal uint Type, State, ControlsAccepted, Win32ExitCode, SpecificExitCode, CheckPoint, WaitHint; }

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntry[] table);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern nint RegisterServiceCtrlHandlerExW(string serviceName, ServiceCtrlHandlerExFn handler, nint context);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetServiceStatus(nint statusHandle, ref ServiceStatusWin status);

    static CancellationTokenSource? s_svcCts;
    static nint s_svcStatusHandle;
    static string? s_svcRoot, s_svcPipe;
    static ServiceCtrlHandlerExFn? s_ctrlHandler;

    static void ReportSvcState(uint state, uint exitCode = 0)
    {
        if (s_svcStatusHandle == 0) return;
        var st = new ServiceStatusWin
        {
            Type = 0x10, // SERVICE_WIN32_OWN_PROCESS
            State = state,
            ControlsAccepted = state == 4 ? 0x5u /* STOP|SHUTDOWN */ : 0u,
            Win32ExitCode = exitCode
        };
        SetServiceStatus(s_svcStatusHandle, ref st);
    }

    static uint OnServiceCtrl(uint control, uint eventType, nint eventData, nint context)
    {
        if (control is 1 /* STOP */ or 5 /* SHUTDOWN */)
        {
            ReportSvcState(3 /* STOP_PENDING */);
            s_svcCts?.Cancel();
            return 0;
        }
        return 0;
    }

    static void OnServiceMain(uint argc, nint argv)
    {
        s_ctrlHandler = OnServiceCtrl;
        s_svcStatusHandle = RegisterServiceCtrlHandlerExW(HostCapabilities.DefaultCacheServiceName, s_ctrlHandler, 0);
        if (s_svcStatusHandle == 0) return;
        ReportSvcState(2 /* START_PENDING */);
        s_svcCts = new CancellationTokenSource();
        ReportSvcState(4 /* RUNNING */);
        try { ServeForeground(s_svcRoot, s_svcPipe, s_svcCts.Token); }
        finally { ReportSvcState(1 /* STOPPED */); s_svcCts.Dispose(); s_svcCts = null; }
    }

    internal static int RunAsWindowsService(string? root, string? pipe)
    {
        s_svcRoot = root;
        s_svcPipe = pipe;
        ServiceMainFn mainFn = OnServiceMain;
        nint namePtr = Marshal.StringToHGlobalUni(HostCapabilities.DefaultCacheServiceName);
        try
        {
            var table = new ServiceTableEntry[2];
            table[0] = new ServiceTableEntry { ServiceName = namePtr, ServiceProc = Marshal.GetFunctionPointerForDelegate(mainFn) };
            table[1] = default;
            bool ok = StartServiceCtrlDispatcherW(table);
            GC.KeepAlive(mainFn);
            return ok ? 0 : Marshal.GetLastWin32Error();
        }
        finally { Marshal.FreeHGlobal(namePtr); }
    }
}
