// SPDX-License-Identifier: GPL-2.0-or-later
// F4.1 Reproducible Capsules built on Broker-only HTTP Range sparse cache + per-chunk SHA-256.
// Zero unsafe C#, zero Worker network access (Broker performs all Range/blob HTTP fetches and
// cryptographic checks; AppContainer Worker sees only verified read-only sectors via RemoteBlock).
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record CapsuleSpec(
    uint Cpus,
    uint RamMiB,
    bool Lightweight = false,
    bool Network = false,
    int TimeoutSeconds = 120);

internal sealed record CapsuleKernelLock(
    string Sha256,
    long Bytes,
    string? Profile = null);

internal sealed record CapsuleInitramfsLock(
    string Sha256,
    long Bytes,
    string? Url = null);

internal sealed record CapsuleRootfsLock(
    string Name,
    string Architecture,
    string Format,
    long Bytes,
    int ChunkSize,
    string Sha256,
    string[] Chunks,
    string? Url = null)
{
    internal RangeManifest ToRangeManifest(string? urlOverride = null) =>
        new(1, Name, Architecture, Format, Bytes, ChunkSize, Sha256, Chunks, urlOverride ?? Url);
}

internal sealed record CapsuleEntrypoint(
    string Command,
    string Workdir = "/",
    Dictionary<string, string>? Env = null);

internal sealed record CapsuleWorkspaceFile(
    string Path,
    long Bytes,
    string Sha256);

internal sealed record CapsuleWorkspaceLock(
    string MountPath,
    string RootSha256,
    CapsuleWorkspaceFile[] Files,
    bool StrictFiles = true);

internal sealed record CapsuleManifest(
    int Version,
    string Schema,
    string Name,
    string Architecture,
    string Mode,
    CapsuleSpec Spec,
    CapsuleKernelLock Kernel,
    CapsuleInitramfsLock Initramfs,
    CapsuleRootfsLock Rootfs,
    CapsuleEntrypoint Entrypoint,
    CapsuleWorkspaceLock? Workspace = null,
    string? Description = null,
    string? CapsuleDigest = null);

internal static class Capsule
{
    internal const string SchemaId = "chrix.capsule/v1";
    const int MaxManifestBytes = 16 * 1024 * 1024;
    const int MaxWorkspaceFiles = 4096;
    const long MaxWorkspaceFileBytes = 256L << 20;
    const long MaxKernelBytes = 96L << 20;
    const long MaxInitramfsBytes = 128L << 20;

    static readonly Regex Hex64 = new("^[0-9a-f]{64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex SafeTag = new("^[a-z][a-z0-9._-]{0,39}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex EnvKeyRx = new("^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly HashSet<string> ForbiddenMountPaths = new(StringComparer.Ordinal)
    {
        "/", "/dev", "/proc", "/sys", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/run", "/var", "/tmp"
    };

    static readonly JsonSerializerOptions CapsuleJsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    static void NotLink(string path)
    {
        if (File.Exists(path) || Directory.Exists(path))
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("reparse point / symlink refused: " + path);
    }

    static bool HasControlChars(string s)
    {
        foreach (char c in s)
            if (c < ' ' || c == '\x7f') return true;
        return false;
    }

    static void ValidateGuestAbsPath(string path, string label, bool disallowSystemRoot = false)
    {
        if (string.IsNullOrWhiteSpace(path) || Encoding.UTF8.GetByteCount(path) > 1024)
            throw new InvalidDataException($"invalid {label}: empty or too long");
        if (!path.StartsWith('/') || path.Contains('\\') || HasControlChars(path))
            throw new InvalidDataException($"invalid {label}: must be clean absolute POSIX path");
        foreach (string seg in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
            if (seg is "." or "..")
                throw new InvalidDataException($"invalid {label}: path traversal segment '{seg}' disallowed");
        string normalized = "/" + string.Join('/', path.Split('/', StringSplitOptions.RemoveEmptyEntries));
        if (disallowSystemRoot && ForbiddenMountPaths.Contains(normalized))
            throw new InvalidDataException($"invalid {label}: system directory '{normalized}' disallowed");
    }

    static void ValidateWorkspaceRelativePath(string relPath)
    {
        if (string.IsNullOrWhiteSpace(relPath) || Encoding.UTF8.GetByteCount(relPath) > 512)
            throw new InvalidDataException("invalid workspace file path: empty or too long");
        if (relPath.StartsWith('/') || relPath.EndsWith('/') || relPath.Contains('\\') || relPath.Contains(':') || HasControlChars(relPath))
            throw new InvalidDataException($"invalid workspace relative path '{relPath}'");
        string[] segs = relPath.Split('/');
        foreach (string seg in segs)
            if (string.IsNullOrEmpty(seg) || seg is "." or "..")
                throw new InvalidDataException($"invalid workspace relative path segment in '{relPath}'");
    }

    internal static string ComputeWorkspaceRootSha256(IEnumerable<CapsuleWorkspaceFile> files)
    {
        var sorted = files.OrderBy(f => f.Path, StringComparer.Ordinal).ToArray();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var f in sorted)
        {
            string line = $"{f.Path}\0{f.Bytes.ToString(CultureInfo.InvariantCulture)}\0{f.Sha256.ToLowerInvariant()}\n";
            hash.AppendData(Encoding.UTF8.GetBytes(line));
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    internal static string ComputeCapsuleDigest(CapsuleManifest m)
    {
        // Canonical JSON digest excluding capsuleDigest itself and mirror transport URLs so
        // capsules are portable across mirrors while ANY mutation to locked hashes, chunks,
        // architecture, kernel, initramfs, spec, entrypoint, or workspace invalidates the digest.
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
        {
            w.WriteStartObject();
            w.WriteNumber("version", m.Version);
            w.WriteString("schema", m.Schema);
            w.WriteString("name", m.Name);
            if (!string.IsNullOrEmpty(m.Description))
                w.WriteString("description", m.Description);
            w.WriteString("architecture", m.Architecture);
            w.WriteString("mode", m.Mode);

            w.WritePropertyName("spec");
            w.WriteStartObject();
            w.WriteNumber("cpus", m.Spec.Cpus);
            w.WriteNumber("ramMiB", m.Spec.RamMiB);
            w.WriteBoolean("lightweight", m.Spec.Lightweight);
            w.WriteBoolean("network", m.Spec.Network);
            w.WriteNumber("timeoutSeconds", m.Spec.TimeoutSeconds);
            w.WriteEndObject();

            w.WritePropertyName("kernel");
            w.WriteStartObject();
            w.WriteString("sha256", m.Kernel.Sha256.ToLowerInvariant());
            w.WriteNumber("bytes", m.Kernel.Bytes);
            if (!string.IsNullOrEmpty(m.Kernel.Profile))
                w.WriteString("profile", m.Kernel.Profile);
            w.WriteEndObject();

            w.WritePropertyName("initramfs");
            w.WriteStartObject();
            w.WriteString("sha256", m.Initramfs.Sha256.ToLowerInvariant());
            w.WriteNumber("bytes", m.Initramfs.Bytes);
            w.WriteEndObject();

            w.WritePropertyName("rootfs");
            w.WriteStartObject();
            w.WriteString("name", m.Rootfs.Name);
            w.WriteString("architecture", m.Rootfs.Architecture);
            w.WriteString("format", m.Rootfs.Format);
            w.WriteNumber("bytes", m.Rootfs.Bytes);
            w.WriteNumber("chunkSize", m.Rootfs.ChunkSize);
            w.WriteString("sha256", m.Rootfs.Sha256.ToLowerInvariant());
            w.WritePropertyName("chunks");
            w.WriteStartArray();
            foreach (string c in m.Rootfs.Chunks) w.WriteStringValue(c.ToLowerInvariant());
            w.WriteEndArray();
            w.WriteEndObject();

            w.WritePropertyName("entrypoint");
            w.WriteStartObject();
            w.WriteString("command", m.Entrypoint.Command);
            w.WriteString("workdir", m.Entrypoint.Workdir);
            if (m.Entrypoint.Env != null && m.Entrypoint.Env.Count > 0)
            {
                w.WritePropertyName("env");
                w.WriteStartObject();
                foreach (var kv in m.Entrypoint.Env.OrderBy(k => k.Key, StringComparer.Ordinal))
                    w.WriteString(kv.Key, kv.Value);
                w.WriteEndObject();
            }
            w.WriteEndObject();

            if (m.Workspace != null)
            {
                w.WritePropertyName("workspace");
                w.WriteStartObject();
                w.WriteString("mountPath", m.Workspace.MountPath);
                w.WriteBoolean("strictFiles", m.Workspace.StrictFiles);
                w.WriteString("rootSha256", m.Workspace.RootSha256.ToLowerInvariant());
                w.WritePropertyName("files");
                w.WriteStartArray();
                foreach (var f in m.Workspace.Files.OrderBy(x => x.Path, StringComparer.Ordinal))
                {
                    w.WriteStartObject();
                    w.WriteString("path", f.Path);
                    w.WriteNumber("bytes", f.Bytes);
                    w.WriteString("sha256", f.Sha256.ToLowerInvariant());
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }
            w.WriteEndObject();
        }
        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }

    internal static void ValidateManifest(CapsuleManifest m, string? urlOverride = null, string? expectedArch = null)
    {
        if (m.Version != 1) throw new InvalidDataException($"unsupported capsule version: {m.Version}");
        if (!string.Equals(m.Schema, SchemaId, StringComparison.Ordinal))
            throw new InvalidDataException($"unsupported capsule schema '{m.Schema}', expected '{SchemaId}'");
        if (string.IsNullOrEmpty(m.Name) || !SafeTag.IsMatch(m.Name))
            throw new InvalidDataException("invalid capsule name");
        if (m.Description != null && (m.Description.Length > 512 || HasControlChars(m.Description)))
            throw new InvalidDataException("invalid capsule description");
        if (m.Architecture is not ("amd64" or "arm64"))
            throw new InvalidDataException("unsupported capsule architecture: " + m.Architecture);
        if (expectedArch != null && m.Architecture != expectedArch)
            throw new InvalidDataException($"capsule architecture mismatch: manifest is '{m.Architecture}', expected '{expectedArch}'");
        if (m.Mode is not ("jit" or "interp"))
            throw new InvalidDataException("unsupported capsule execution mode: " + m.Mode);

        if (m.Spec == null) throw new InvalidDataException("missing capsule spec");
        if (m.Spec.Cpus is < 1 or > HostCapabilities.MaxKernelGuestCpus)
            throw new InvalidDataException($"capsule cpus out of range 1..{HostCapabilities.MaxKernelGuestCpus}");
        int maxRamMiB = Admission.MaxGuestRamMiBFor(m.Architecture);
        if (m.Spec.RamMiB < Admission.MinGuestRamMiB || m.Spec.RamMiB > maxRamMiB)
            throw new InvalidDataException($"capsule ramMiB out of range {Admission.MinGuestRamMiB}..{maxRamMiB}");
        if (m.Spec.TimeoutSeconds is < 1 or > 3600)
            throw new InvalidDataException("capsule timeoutSeconds out of range 1..3600");

        if (m.Kernel == null || string.IsNullOrEmpty(m.Kernel.Sha256) || !Hex64.IsMatch(m.Kernel.Sha256))
            throw new InvalidDataException("capsule kernel.sha256 must be a locked 64-hex SHA-256 digest");
        if (m.Kernel.Bytes is <= 0 or > MaxKernelBytes)
            throw new InvalidDataException("capsule kernel.bytes out of bounds");
        if (m.Kernel.Profile != null && (m.Kernel.Profile.Length > 64 || HasControlChars(m.Kernel.Profile)))
            throw new InvalidDataException("invalid capsule kernel.profile");

        if (m.Initramfs == null || string.IsNullOrEmpty(m.Initramfs.Sha256) || !Hex64.IsMatch(m.Initramfs.Sha256))
            throw new InvalidDataException("capsule initramfs.sha256 must be a locked 64-hex SHA-256 digest");
        if (m.Initramfs.Bytes is <= 0 or > MaxInitramfsBytes)
            throw new InvalidDataException("capsule initramfs.bytes out of bounds");
        if (m.Initramfs.Url != null)
            RangeImageStore.ValidateUrl(m.Initramfs.Url);

        if (m.Rootfs == null) throw new InvalidDataException("missing capsule rootfs");
        if (m.Rootfs.Architecture != m.Architecture)
            throw new InvalidDataException($"cross-architecture mismatch: capsule='{m.Architecture}' vs rootfs='{m.Rootfs.Architecture}'");
        RangeImageStore.ValidateManifest(m.Rootfs.ToRangeManifest(urlOverride), urlOverride);

        if (m.Entrypoint == null) throw new InvalidDataException("missing capsule entrypoint");
        if (string.IsNullOrWhiteSpace(m.Entrypoint.Command) || m.Entrypoint.Command.Contains('\0') || Encoding.UTF8.GetByteCount(m.Entrypoint.Command) > 4096)
            throw new InvalidDataException("invalid capsule entrypoint.command");
        ValidateGuestAbsPath(m.Entrypoint.Workdir, "entrypoint.workdir", disallowSystemRoot: false);
        if (m.Entrypoint.Env != null)
        {
            if (m.Entrypoint.Env.Count > 64) throw new InvalidDataException("capsule entrypoint.env exceeds 64 entries");
            foreach (var kv in m.Entrypoint.Env)
            {
                if (!EnvKeyRx.IsMatch(kv.Key)) throw new InvalidDataException("invalid capsule env var name: " + kv.Key);
                if (kv.Value == null || kv.Value.Contains('\0') || Encoding.UTF8.GetByteCount(kv.Value) > 4096)
                    throw new InvalidDataException("invalid capsule env value for: " + kv.Key);
            }
        }

        if (m.Workspace != null)
        {
            ValidateGuestAbsPath(m.Workspace.MountPath, "workspace.mountPath", disallowSystemRoot: true);
            if (m.Workspace.Files == null || m.Workspace.Files.Length > MaxWorkspaceFiles)
                throw new InvalidDataException("invalid capsule workspace.files");
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in m.Workspace.Files)
            {
                if (f == null) throw new InvalidDataException("null workspace file entry");
                ValidateWorkspaceRelativePath(f.Path);
                if (!seen.Add(f.Path)) throw new InvalidDataException("duplicate workspace file path: " + f.Path);
                if (f.Bytes is < 0 or > MaxWorkspaceFileBytes) throw new InvalidDataException("workspace file size out of bounds: " + f.Path);
                if (string.IsNullOrEmpty(f.Sha256) || !Hex64.IsMatch(f.Sha256))
                    throw new InvalidDataException("invalid workspace file SHA-256: " + f.Path);
            }
            if (string.IsNullOrEmpty(m.Workspace.RootSha256) || !Hex64.IsMatch(m.Workspace.RootSha256))
                throw new InvalidDataException("invalid workspace.rootSha256");
            string expectedRoot = ComputeWorkspaceRootSha256(m.Workspace.Files);
            if (!expectedRoot.Equals(m.Workspace.RootSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"workspace.rootSha256 mismatch: expected {expectedRoot}, got {m.Workspace.RootSha256}");
        }

        if (string.IsNullOrEmpty(m.CapsuleDigest) || !Hex64.IsMatch(m.CapsuleDigest))
            throw new InvalidDataException("capsuleDigest is required and must be a 64-hex SHA-256 digest");
        string computed = ComputeCapsuleDigest(m);
        if (!computed.Equals(m.CapsuleDigest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"capsuleDigest mismatch: manifest tampered (expected {computed}, got {m.CapsuleDigest})");
    }

    internal static (CapsuleManifest Manifest, int RawBytes) LoadManifest(string manifestPath, string? urlOverride = null, string? expectedArch = null)
    {
        string full = Path.GetFullPath(manifestPath);
        if (!File.Exists(full)) throw new FileNotFoundException("capsule manifest not found", full);
        NotLink(full);
        var fi = new FileInfo(full);
        if (fi.Length is <= 0 or > MaxManifestBytes)
            throw new InvalidDataException("capsule manifest size out of bounds");
        byte[] raw = File.ReadAllBytes(full);
        CapsuleManifest manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<CapsuleManifest>(raw, CapsuleJsonOpts)
                ?? throw new InvalidDataException("empty capsule manifest");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("malformed capsule JSON: " + ex.Message, ex);
        }
        ValidateManifest(manifest, urlOverride, expectedArch);
        return (manifest, raw.Length);
    }

    static string EnsureSafeWorkspaceRoot(string dir)
    {
        string full = Path.GetFullPath(dir);
        if (!Directory.Exists(full)) throw new DirectoryNotFoundException("workspace directory not found: " + full);
        NotLink(full);
        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root) || full.TrimEnd('\\', '/').Equals(root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("refusing filesystem root as capsule workspace: " + full);
        return full;
    }

    static CapsuleWorkspaceLock ScanWorkspaceDirectory(string dir, string mountPath, bool strictFiles)
    {
        ValidateGuestAbsPath(mountPath, "workspace.mountPath", disallowSystemRoot: true);
        string root = EnsureSafeWorkspaceRoot(dir);
        List<CapsuleWorkspaceFile> files = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Walk(string current)
        {
            NotLink(current);
            foreach (string sub in Directory.EnumerateDirectories(current).OrderBy(s => s, StringComparer.Ordinal))
                Walk(sub);
            foreach (string file in Directory.EnumerateFiles(current).OrderBy(s => s, StringComparer.Ordinal))
            {
                NotLink(file);
                string rel = Path.GetRelativePath(root, file).Replace('\\', '/');
                ValidateWorkspaceRelativePath(rel);
                if (!seen.Add(rel)) throw new InvalidDataException("case-colliding workspace path: " + rel);
                if (files.Count >= MaxWorkspaceFiles) throw new InvalidDataException("workspace exceeds file limit");
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (fs.Length > MaxWorkspaceFileBytes) throw new InvalidDataException("workspace file exceeds size limit: " + rel);
                string sha = Convert.ToHexStringLower(SHA256.HashData(fs));
                files.Add(new CapsuleWorkspaceFile(rel, fs.Length, sha));
            }
        }

        Walk(root);
        var sorted = files.OrderBy(f => f.Path, StringComparer.Ordinal).ToArray();
        string rootSha = ComputeWorkspaceRootSha256(sorted);
        return new CapsuleWorkspaceLock(mountPath, rootSha, sorted, strictFiles);
    }

    static (string FullDir, int VerifiedFiles, long VerifiedBytes) VerifyWorkspaceDirectory(string dir, CapsuleWorkspaceLock locked)
    {
        string root = EnsureSafeWorkspaceRoot(dir);
        string rootPrefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        var expectedMap = new Dictionary<string, CapsuleWorkspaceFile>(StringComparer.Ordinal);
        foreach (var f in locked.Files) expectedMap[f.Path] = f;

        var found = new HashSet<string>(StringComparer.Ordinal);
        long totalBytes = 0;

        void Walk(string current)
        {
            NotLink(current);
            foreach (string sub in Directory.EnumerateDirectories(current).OrderBy(s => s, StringComparer.Ordinal))
                Walk(sub);
            foreach (string file in Directory.EnumerateFiles(current).OrderBy(s => s, StringComparer.Ordinal))
            {
                NotLink(file);
                string fullFile = Path.GetFullPath(file);
                if (!fullFile.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("workspace file escaped root directory: " + fullFile);
                string rel = Path.GetRelativePath(root, fullFile).Replace('\\', '/');
                if (!expectedMap.TryGetValue(rel, out var exp))
                {
                    if (locked.StrictFiles)
                        throw new InvalidDataException("unexpected unpinned file in locked workspace: " + rel);
                    continue;
                }
                using var fs = new FileStream(fullFile, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (fs.Length != exp.Bytes)
                    throw new InvalidDataException($"workspace file size mismatch for '{rel}': expected {exp.Bytes}, got {fs.Length}");
                string actualSha = Convert.ToHexStringLower(SHA256.HashData(fs));
                if (!actualSha.Equals(exp.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException($"workspace file SHA-256 mismatch for '{rel}': expected {exp.Sha256}, got {actualSha}");
                found.Add(rel);
                totalBytes += fs.Length;
            }
        }

        Walk(root);
        foreach (var f in locked.Files)
            if (!found.Contains(f.Path))
                throw new FileNotFoundException("missing locked workspace file: " + f.Path);
        return (root, found.Count, totalBytes);
    }

    static string DefaultKernelPath(string arch)
    {
        if (arch == "amd64")
        {
            string x64Path = Path.Combine(Path.GetDirectoryName(Program.Runtime)!, "x64", "chrix-kernel.dll");
            if (File.Exists(x64Path)) return x64Path;
        }
        return Path.Combine(Program.Runtime, "chrix-kernel.dll");
    }

    static string ResolveAndVerifyKernel(CapsuleManifest m, string? kernelOverride)
    {
        string path = Path.GetFullPath(kernelOverride ?? DefaultKernelPath(m.Architecture));
        if (!File.Exists(path))
            throw new FileNotFoundException($"locked kernel not found for {m.Architecture}", path);
        NotLink(path);
        KernelManager.ValidatePeKernel(path);
        var fi = new FileInfo(path);
        if (fi.Length != m.Kernel.Bytes)
            throw new InvalidDataException($"locked kernel length mismatch: manifest expects {m.Kernel.Bytes}, local '{path}' has {fi.Length}");
        string actual = Program.Hash(path);
        if (!actual.Equals(m.Kernel.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"locked kernel SHA-256 mismatch: manifest expects {m.Kernel.Sha256}, local '{path}' has {actual}");
        return path;
    }

    static bool MatchesLockedFile(string path, string expectedSha256, long expectedBytes, out string? actualSha, out long actualBytes)
    {
        actualSha = null; actualBytes = -1;
        if (!File.Exists(path)) return false;
        NotLink(path);
        var fi = new FileInfo(path);
        actualBytes = fi.Length;
        actualSha = Program.Hash(path);
        return actualBytes == expectedBytes && actualSha.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase);
    }

    static string ResolveAndVerifyInitramfs(CapsuleManifest m, string? initramfsOverride, string? initramfsUrlOverride, bool allowRemoteFetch)
    {
        if (!string.IsNullOrWhiteSpace(initramfsOverride))
        {
            string full = Path.GetFullPath(initramfsOverride);
            if (!File.Exists(full)) throw new FileNotFoundException("initramfs not found", full);
            if (!MatchesLockedFile(full, m.Initramfs.Sha256, m.Initramfs.Bytes, out string? gotSha, out long gotLen))
                throw new InvalidDataException($"initramfs digest/length mismatch for '{full}': expected {m.Initramfs.Sha256} ({m.Initramfs.Bytes}B), got {gotSha} ({gotLen}B)");
            return full;
        }

        // 1. Try local assets manifest matching the capsule architecture.
        try
        {
            var assets = Workspace.ReadAssets(m.Architecture);
            string localInitrd = Workspace.Asset(assets, assets.Initrd);
            if (MatchesLockedFile(localInitrd, m.Initramfs.Sha256, m.Initramfs.Bytes, out _, out _))
                return localInitrd;
        }
        catch { }

        // 2. Try Broker blob cache (.range-cache-v1/blobs/<sha256>.bin).
        string blobPath = Path.Combine(Workspace.Home, ".range-cache-v1", "blobs", m.Initramfs.Sha256.ToLowerInvariant() + ".bin");
        if (File.Exists(blobPath))
        {
            if (!MatchesLockedFile(blobPath, m.Initramfs.Sha256, m.Initramfs.Bytes, out string? bSha, out long bLen))
                throw new InvalidDataException($"cached initramfs blob corrupted: expected {m.Initramfs.Sha256} ({m.Initramfs.Bytes}B), got {bSha} ({bLen}B)");
            return blobPath;
        }

        // 3. Optional Broker-only verified HTTP download when an initramfs URL is provided.
        string? fetchUrl = initramfsUrlOverride ?? m.Initramfs.Url;
        if (allowRemoteFetch && !string.IsNullOrWhiteSpace(fetchUrl))
            return RangeImageStore.FetchVerifiedBlob(fetchUrl, m.Initramfs.Sha256, m.Initramfs.Bytes, "blobs");

        throw new FileNotFoundException($"locked initramfs {m.Initramfs.Sha256} ({m.Initramfs.Bytes}B) not found locally for {m.Architecture}; pass --initramfs FILE or --initramfs-url URL");
    }

    static string ResolveBlankUpper(string arch, string? blankOverride)
    {
        if (!string.IsNullOrWhiteSpace(blankOverride))
        {
            string full = Path.GetFullPath(blankOverride);
            if (!File.Exists(full)) throw new FileNotFoundException("blank ext4 template not found", full);
            NotLink(full);
            Workspace.CheckExt4Superblock(full);
            return full;
        }
        var a = Workspace.ReadAssets(arch);
        string blank = Workspace.Asset(a, a.Blank);
        NotLink(blank);
        if (!Program.Hash(blank).Equals(a.BlankSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("blank upper template digest mismatch");
        Workspace.CheckExt4Superblock(blank);
        return blank;
    }

    static string PosixQuote(string s) => "'" + s.Replace("'", "'\\''") + "'";

    static string BuildGuestShellCommand(CapsuleManifest m, string? shareSlot)
    {
        var sb = new StringBuilder();
        if (m.Workspace != null && !string.IsNullOrEmpty(shareSlot))
        {
            string hostMount = "/mnt/" + shareSlot;
            string dst = "/" + string.Join('/', m.Workspace.MountPath.Split('/', StringSplitOptions.RemoveEmptyEntries));
            if (!dst.Equals(hostMount, StringComparison.Ordinal))
            {
                string? parent = dst.LastIndexOf('/') > 0 ? dst[..dst.LastIndexOf('/')] : null;
                if (!string.IsNullOrEmpty(parent))
                    sb.Append("mkdir -p ").Append(PosixQuote(parent)).Append(" && ");
                sb.Append("rm -rf ").Append(PosixQuote(dst))
                  .Append(" && ln -s ").Append(PosixQuote(hostMount)).Append(' ').Append(PosixQuote(dst)).Append(" && ");
            }
        }
        if (m.Entrypoint.Env != null)
        {
            foreach (var kv in m.Entrypoint.Env.OrderBy(k => k.Key, StringComparer.Ordinal))
                sb.Append("export ").Append(kv.Key).Append('=').Append(PosixQuote(kv.Value)).Append("; ");
        }
        sb.Append("cd ").Append(PosixQuote(m.Entrypoint.Workdir)).Append(" && (").Append(m.Entrypoint.Command).Append(')');
        return sb.ToString();
    }

    internal static object Export(
        string outPath,
        string name,
        string rootfsPath,
        string? arch,
        string? format,
        int chunkSize,
        string? rootfsUrl,
        string? kernelPath,
        string? kernelProfile,
        string? initramfsPath,
        string? initramfsUrl,
        string command,
        string workdir,
        Dictionary<string, string>? env,
        string? workspaceDir,
        string workspaceMount,
        bool strictFiles,
        uint cpus,
        uint ramMiB,
        string? mode,
        bool lightweight,
        bool network,
        int timeoutSeconds,
        string? description)
    {
        string effectiveArch = arch ?? "amd64";
        if (effectiveArch is not ("amd64" or "arm64"))
            throw new ArgumentException("arch must be amd64 or arm64");
        string effectiveMode = mode ?? (effectiveArch == "amd64" ? "jit" : "interp");
        string fullRootfs = Path.GetFullPath(rootfsPath);
        if (!File.Exists(fullRootfs)) throw new FileNotFoundException("rootfs image not found", fullRootfs);
        NotLink(fullRootfs);
        string effectiveFormat = format ?? (fullRootfs.EndsWith(".erofs", StringComparison.OrdinalIgnoreCase) ? "erofs" : "squashfs");

        string fullKernel = Path.GetFullPath(kernelPath ?? DefaultKernelPath(effectiveArch));
        if (!File.Exists(fullKernel)) throw new FileNotFoundException("kernel PE not found", fullKernel);
        NotLink(fullKernel);
        KernelManager.ValidatePeKernel(fullKernel);
        var kernelLock = new CapsuleKernelLock(Program.Hash(fullKernel), new FileInfo(fullKernel).Length, kernelProfile);

        string fullInitrd;
        if (!string.IsNullOrWhiteSpace(initramfsPath))
            fullInitrd = Path.GetFullPath(initramfsPath);
        else
        {
            var a = Workspace.ReadAssets(effectiveArch);
            fullInitrd = Workspace.Asset(a, a.Initrd);
        }
        if (!File.Exists(fullInitrd)) throw new FileNotFoundException("initramfs not found", fullInitrd);
        NotLink(fullInitrd);
        if (initramfsUrl != null) RangeImageStore.ValidateUrl(initramfsUrl);
        var initrdLock = new CapsuleInitramfsLock(Program.Hash(fullInitrd), new FileInfo(fullInitrd).Length, initramfsUrl);

        if (rootfsUrl != null) RangeImageStore.ValidateUrl(rootfsUrl);
        var rangeIdx = RangeImageStore.BuildIndex(fullRootfs, name, effectiveArch, effectiveFormat, chunkSize, outPath: null);
        var rootfsLock = new CapsuleRootfsLock(
            rangeIdx.Name, rangeIdx.Architecture, rangeIdx.Format,
            rangeIdx.Bytes, rangeIdx.ChunkSize, rangeIdx.Sha256, rangeIdx.Chunks, rootfsUrl);

        CapsuleWorkspaceLock? wsLock = null;
        if (!string.IsNullOrWhiteSpace(workspaceDir))
            wsLock = ScanWorkspaceDirectory(workspaceDir, workspaceMount, strictFiles);

        var spec = new CapsuleSpec(cpus, ramMiB, lightweight, network, timeoutSeconds);
        var entry = new CapsuleEntrypoint(command, workdir, env != null && env.Count > 0 ? new Dictionary<string, string>(env, StringComparer.Ordinal) : null);
        var draft = new CapsuleManifest(
            1, SchemaId, name, effectiveArch, effectiveMode, spec, kernelLock, initrdLock, rootfsLock, entry, wsLock, description, null);
        string digest = ComputeCapsuleDigest(draft);
        var finalManifest = draft with { CapsuleDigest = digest };
        ValidateManifest(finalManifest);

        string fullOut = Path.GetFullPath(outPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullOut)!);
        NotLink(fullOut);
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(finalManifest, CapsuleJsonOpts);
        string tmp = fullOut + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(tmp, jsonBytes);
            File.Move(tmp, fullOut, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }

        return new
        {
            exported = true,
            path = fullOut,
            manifestBytes = jsonBytes.Length,
            capsuleDigest = digest,
            name = finalManifest.Name,
            architecture = finalManifest.Architecture,
            mode = finalManifest.Mode,
            kernelSha256 = kernelLock.Sha256,
            initramfsSha256 = initrdLock.Sha256,
            rootfsSha256 = rootfsLock.Sha256,
            rootfsBytes = rootfsLock.Bytes,
            chunkSize = rootfsLock.ChunkSize,
            chunks = rootfsLock.Chunks.Length,
            workspaceFiles = wsLock?.Files.Length ?? 0,
            workspaceRootSha256 = wsLock?.RootSha256,
        };
    }

    internal static object Verify(
        string manifestPath,
        string? urlOverride,
        string? kernelOverride,
        string? initramfsOverride,
        string? workspaceDir,
        bool checkRuntime,
        bool checkCache,
        string? expectedArch)
    {
        var (m, rawBytes) = LoadManifest(manifestPath, urlOverride, expectedArch);

        bool runtimeVerified = false;
        string? verifiedKernel = null, verifiedInitrd = null;
        if (checkRuntime || kernelOverride != null || initramfsOverride != null)
        {
            verifiedKernel = ResolveAndVerifyKernel(m, kernelOverride);
            verifiedInitrd = ResolveAndVerifyInitramfs(m, initramfsOverride, null, allowRemoteFetch: false);
            runtimeVerified = true;
        }

        bool workspaceVerified = false;
        int wsFiles = 0; long wsBytes = 0;
        if (!string.IsNullOrWhiteSpace(workspaceDir))
        {
            if (m.Workspace == null)
                throw new InvalidDataException("manifest has no locked workspace section to verify against");
            (_, wsFiles, wsBytes) = VerifyWorkspaceDirectory(workspaceDir, m.Workspace);
            workspaceVerified = true;
        }

        var cacheStats = RangeImageStore.GetCacheEntryStats(m.Rootfs.ToRangeManifest(urlOverride));
        int verifiedCachedChunks = 0;
        if (checkCache && cacheStats.Exists)
            verifiedCachedChunks = RangeImageStore.VerifyCachedChunksOnDisk(m.Rootfs.ToRangeManifest(urlOverride));

        return new
        {
            valid = true,
            schema = m.Schema,
            name = m.Name,
            capsuleDigest = m.CapsuleDigest,
            manifestBytes = rawBytes,
            architecture = m.Architecture,
            mode = m.Mode,
            spec = m.Spec,
            kernelSha256 = m.Kernel.Sha256,
            initramfsSha256 = m.Initramfs.Sha256,
            rootfsSha256 = m.Rootfs.Sha256,
            rootfsFormat = m.Rootfs.Format,
            rootfsBytes = m.Rootfs.Bytes,
            chunkSize = m.Rootfs.ChunkSize,
            totalChunks = cacheStats.TotalChunks,
            cachedChunks = cacheStats.CachedChunks,
            cacheSparse = cacheStats.Sparse,
            runtimeVerified,
            verifiedKernel,
            verifiedInitrd,
            workspaceVerified,
            workspaceFiles = wsFiles,
            workspaceBytes = wsBytes,
            cacheVerified = checkCache,
            verifiedCachedChunks,
        };
    }

    internal static int Run(
        string manifestPath,
        string? urlOverride,
        string? kernelOverride,
        string? initramfsOverride,
        string? initramfsUrlOverride,
        string? workspaceDir,
        string? blankOverride,
        uint cpusOverride,
        uint ramOverride,
        string? modeOverride,
        int timeoutOverride,
        bool adminOptIn,
        bool jsonOutput)
    {
        var sw = Stopwatch.StartNew();
        var (m, rawBytes) = LoadManifest(manifestPath, urlOverride);

        // 1. Cryptographically verify locked kernel PE & initramfs BEFORE launching anything.
        string kernelPath = ResolveAndVerifyKernel(m, kernelOverride);
        string initrdPath = ResolveAndVerifyInitramfs(m, initramfsOverride, initramfsUrlOverride, allowRemoteFetch: true);
        string blankPath = ResolveBlankUpper(m.Architecture, blankOverride);

        // 2. Cryptographically verify locked workspace directory (fail-closed if manifest requires workspace).
        string? verifiedWsDir = null;
        int wsVerifiedFiles = 0;
        if (m.Workspace != null)
        {
            if (string.IsNullOrWhiteSpace(workspaceDir))
                throw new ArgumentException("capsule manifest locks a workspace; pass --workspace DIR");
            (verifiedWsDir, wsVerifiedFiles, _) = VerifyWorkspaceDirectory(workspaceDir, m.Workspace);
        }
        else if (!string.IsNullOrWhiteSpace(workspaceDir))
        {
            throw new ArgumentException("capsule manifest has no locked workspace section; refusing unverified --workspace");
        }

        // 3. Prepare content-addressed Broker sparse cache (.range-cache-v1/<rootfsSha256>).
        var rangeManifest = RangeImageStore.EnsureCachedManifest(m.Rootfs.ToRangeManifest(urlOverride), urlOverride);
        var preStats = RangeImageStore.GetCacheEntryStats(rangeManifest);

        uint effectiveCpus = cpusOverride != 0 ? cpusOverride : m.Spec.Cpus;
        uint effectiveRam = ramOverride != 0 ? ramOverride : m.Spec.RamMiB;
        string effectiveMode = modeOverride ?? m.Mode;
        int effectiveTimeout = timeoutOverride != 0 ? timeoutOverride : m.Spec.TimeoutSeconds;
        if (effectiveCpus is < 1 or > HostCapabilities.MaxKernelGuestCpus)
            throw new ArgumentException($"cpus must be 1..{HostCapabilities.MaxKernelGuestCpus}");
        int maxRamMiB = Admission.MaxGuestRamMiBFor(m.Architecture);
        if (effectiveRam < Admission.MinGuestRamMiB || effectiveRam > maxRamMiB)
            throw new ArgumentException($"ram must be {Admission.MinGuestRamMiB}..{maxRamMiB}");
        if (effectiveMode is not ("jit" or "interp"))
            throw new ArgumentException("mode must be jit or interp");
        if (effectiveTimeout is < 1 or > 3600)
            throw new ArgumentException("timeout must be 1..3600 seconds");

        // 4. Create clean ephemeral overlay.ext4 for 100% reproducible fresh run state.
        string runId = Guid.NewGuid().ToString("N");
        string runsRoot = Path.Combine(Workspace.Home, ".capsule-runs");
        Directory.CreateDirectory(runsRoot); NotLink(runsRoot);
        string runDir = Path.Combine(runsRoot, runId);
        Directory.CreateDirectory(runDir); NotLink(runDir);
        string upperPath = Path.Combine(runDir, "overlay.ext4");

        long fetchedChunks = 0, cacheHits = 0, fetchedBytes = 0;
        bool isSparse = preStats.Sparse;

        try
        {
            DiskCopy.Copy(blankPath, upperPath);
            string pipeName = "chrix-cap-" + runId;

            string? shareSlot = null;
            string grantArgs = m.Spec.Network ? " chrix.net=ipv4" : "";
            if (verifiedWsDir != null)
            {
                string? vol = Path.GetPathRoot(verifiedWsDir);
                shareSlot = vol?.Length == 3 && char.IsAsciiLetter(vol[0]) ? char.ToLowerInvariant(vol[0]).ToString() : "host";
                grantArgs += $" chrix.share=ro:{shareSlot}";
            }

            string bootCmdline = m.Architecture == "amd64"
                ? "console=hvc0 rdinit=/init" + grantArgs
                : (m.Rootfs.Format == "erofs" ? "console=hvc0 rdinit=/chrix-erofs-init" : "console=hvc0 rdinit=/init") + grantArgs;

            var plan = new BootPlan(
                Runtime: Program.Runtime,
                Initrd: initrdPath,
                Digest: m.Initramfs.Sha256,
                Cmdline: bootCmdline,
                Ram: effectiveRam,
                Mode: effectiveMode,
                Lower: "range:" + rangeManifest.Sha256,
                LowerHash: rangeManifest.Sha256,
                Upper: upperPath,
                Share: verifiedWsDir,
                ShareWrite: false,
                Network: m.Spec.Network,
                Forwards: [],
                Timeout: Math.Min(86400, effectiveTimeout + 60),
                Arch: m.Architecture,
                InstanceId: runId,
                Cpus: effectiveCpus,
                KernelPath: kernelPath,
                KernelSha256: m.Kernel.Sha256,
                AdminOptIn: adminOptIn,
                FastNetwork: m.Spec.Network,
                Headless: true,
                OnRangeStats: (fc, ch, fb, sp) => { fetchedChunks = fc; cacheHits = ch; fetchedBytes = fb; isSparse = sp; });

            using var ctl = new Control(pipeName);
            using var brokerCts = new CancellationTokenSource();
            var brokerDone = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var brokerThread = new Thread(() =>
            {
                try
                {
                    int ec = Broker.Run(plan, Stream.Null, Stream.Null, ctl, brokerCts.Token);
                    brokerDone.TrySetResult(ec);
                }
                catch (Exception ex)
                {
                    brokerDone.TrySetException(ex);
                }
            })
            { Name = "chrix-capsule-broker", IsBackground = true };
            brokerThread.Start();

            int guestExit = 1;
            byte[] stdoutBytes = [];
            try
            {
                // Wait for guest agent readiness; immediately fail if Broker faults (e.g., Range tamper error).
                long readyDeadline = Environment.TickCount64 + Math.Min(effectiveTimeout, 90) * 1000L;
                bool ready = false;
                while (Environment.TickCount64 < readyDeadline)
                {
                    if (brokerDone.Task.IsCompleted)
                        break;
                    try
                    {
                        using var pingCts = new CancellationTokenSource(3000);
                        var ping = Control.Request(pipeName, new("exec", "true", Timeout: 3), pingCts.Token).GetAwaiter().GetResult();
                        if (ping.Exit == 0) { ready = true; break; }
                    }
                    catch { }
                    Thread.Sleep(120);
                }
                if (!ready)
                {
                    if (brokerDone.Task.IsFaulted)
                        brokerDone.Task.GetAwaiter().GetResult(); // rethrow exact Range/integrity failure!
                    throw new TimeoutException("capsule guest did not become ready before timeout");
                }

                string guestCmd = BuildGuestShellCommand(m, shareSlot);
                int execTimeout = Math.Clamp(effectiveTimeout, 1, 120);
                using var execCts = new CancellationTokenSource(TimeSpan.FromSeconds(execTimeout + 15));
                var execTask = Control.Request(pipeName, new("exec", guestCmd, Timeout: execTimeout), execCts.Token);
                var winner = Task.WhenAny(execTask, brokerDone.Task).GetAwaiter().GetResult();
                if (winner == brokerDone.Task && brokerDone.Task.IsFaulted)
                    brokerDone.Task.GetAwaiter().GetResult(); // propagate exact Broker Range integrity error!

                Outcome outcome = execTask.GetAwaiter().GetResult();
                guestExit = outcome.Exit;
                stdoutBytes = string.IsNullOrEmpty(outcome.Base64) ? [] : Convert.FromBase64String(outcome.Base64);

                // Clean guest poweroff so Broker flushes telemetry cleanly and exits 0.
                try
                {
                    using var stopCts = new CancellationTokenSource(10000);
                    _ = Control.Request(pipeName, new("shutdown", "poweroff", Timeout: 10), stopCts.Token).GetAwaiter().GetResult();
                }
                catch { }
            }
            catch
            {
                brokerCts.Cancel();
                throw;
            }

            if (!brokerDone.Task.Wait(TimeSpan.FromSeconds(30)))
            {
                brokerCts.Cancel();
                throw new TimeoutException("capsule broker did not exit cleanly after poweroff");
            }
            int brokerExit = brokerDone.Task.GetAwaiter().GetResult();
            sw.Stop();

            var postStats = RangeImageStore.GetCacheEntryStats(rangeManifest);
            string stdoutSha = Convert.ToHexStringLower(SHA256.HashData(stdoutBytes));
            double fetchedPct = rangeManifest.Chunks.Length == 0 ? 0.0 : Math.Round(fetchedChunks * 100.0 / rangeManifest.Chunks.Length, 2);
            double cachedPct = postStats.TotalChunks == 0 ? 0.0 : Math.Round(postStats.CachedChunks * 100.0 / postStats.TotalChunks, 2);

            if (jsonOutput)
            {
                var report = new
                {
                    name = m.Name,
                    capsuleDigest = m.CapsuleDigest,
                    manifestBytes = rawBytes,
                    architecture = m.Architecture,
                    mode = effectiveMode,
                    cpus = effectiveCpus,
                    ramMiB = effectiveRam,
                    workerNetwork = m.Spec.Network,
                    kernelSha256 = m.Kernel.Sha256,
                    initramfsSha256 = m.Initramfs.Sha256,
                    rootfsSha256 = rangeManifest.Sha256,
                    rootfsBytes = rangeManifest.Bytes,
                    chunkSize = rangeManifest.ChunkSize,
                    totalChunks = postStats.TotalChunks,
                    preCachedChunks = preStats.CachedChunks,
                    fetchedChunks,
                    cacheHitReads = cacheHits,
                    cachedChunksAfter = postStats.CachedChunks,
                    fetchedBytes,
                    fetchedPct,
                    cachedPct,
                    sparse = isSparse,
                    workspaceVerified = verifiedWsDir != null,
                    workspaceFiles = wsVerifiedFiles,
                    guestExit,
                    brokerExit,
                    runtimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    stdoutSha256 = stdoutSha,
                    stdout = Encoding.UTF8.GetString(stdoutBytes),
                };
                Console.WriteLine(JsonSerializer.Serialize(report, Workspace.Json));
            }
            else
            {
                if (stdoutBytes.Length > 0)
                    Console.OpenStandardOutput().Write(stdoutBytes);
                Console.Error.WriteLine($"[capsule] name={m.Name} digest={m.CapsuleDigest![..12]} arch={m.Architecture} fetched={fetchedChunks}/{postStats.TotalChunks} ({fetchedPct:F2}%) cached={postStats.CachedChunks}/{postStats.TotalChunks} fetchedBytes={fetchedBytes} sparse={isSparse} guestExit={guestExit} brokerExit={brokerExit} stdoutSha256={stdoutSha[..16]} ms={sw.Elapsed.TotalMilliseconds:F1}");
            }

            return brokerExit != 0 ? brokerExit : guestExit;
        }
        finally
        {
            try { if (Directory.Exists(runDir)) Directory.Delete(runDir, recursive: true); } catch { }
        }
    }

    internal static int Cli(string[] a)
    {
        if (a.Length < 2)
            throw new ArgumentException("capsule export|verify|run ...");
        int Emit(object o) { Console.WriteLine(JsonSerializer.Serialize(o, Workspace.Json)); return 0; }
        switch (a[1])
        {
            case "export":
            {
                string? outPath = null, name = null, rootfs = null, arch = null, format = null, url = null, kernel = null, kprof = null, initrd = null, initrdUrl = null, cmd = null, workdir = "/", wsDir = null, wsMount = "/workspace", mode = null, desc = null;
                int chunkSize = 262144, timeout = 120;
                uint cpus = 1, ram = 256;
                bool lightweight = false, network = false, strictFiles = true;
                Dictionary<string, string> env = new(StringComparer.Ordinal);
                for (int i = 2; i < a.Length; i++)
                {
                    switch (a[i])
                    {
                        case "--out": outPath = a[++i]; break;
                        case "--name": name = a[++i]; break;
                        case "--rootfs": rootfs = a[++i]; break;
                        case "--arch": arch = a[++i]; break;
                        case "--format": format = a[++i]; break;
                        case "--chunk-size": chunkSize = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--url": url = a[++i]; break;
                        case "--kernel": kernel = a[++i]; break;
                        case "--kernel-profile": kprof = a[++i]; break;
                        case "--initramfs": initrd = a[++i]; break;
                        case "--initramfs-url": initrdUrl = a[++i]; break;
                        case "--cmd": cmd = a[++i]; break;
                        case "--workdir": workdir = a[++i]; break;
                        case "--env":
                            string kv = a[++i];
                            int eq = kv.IndexOf('=');
                            if (eq <= 0) throw new ArgumentException("--env expects KEY=VALUE");
                            env[kv[..eq]] = kv[(eq + 1)..];
                            break;
                        case "--workspace": wsDir = a[++i]; break;
                        case "--workspace-mount": wsMount = a[++i]; break;
                        case "--no-strict-workspace": strictFiles = false; break;
                        case "--cpus": cpus = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--ram": ram = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--mode": mode = a[++i]; break;
                        case "--lightweight": lightweight = true; break;
                        case "--network": network = true; break;
                        case "--timeout": timeout = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--description": desc = a[++i]; break;
                        default: throw new ArgumentException("unknown capsule export option: " + a[i]);
                    }
                }
                if (string.IsNullOrWhiteSpace(outPath) || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(rootfs) || string.IsNullOrWhiteSpace(cmd))
                    throw new ArgumentException("capsule export requires --out FILE --name NAME --rootfs IMAGE --cmd COMMAND");
                return Emit(Export(outPath, name, rootfs, arch, format, chunkSize, url, kernel, kprof, initrd, initrdUrl, cmd, workdir, env, wsDir, wsMount, strictFiles, cpus, ram, mode, lightweight, network, timeout, desc));
            }
            case "verify" when a.Length >= 3:
            {
                string manifest = a[2];
                string? url = null, kernel = null, initrd = null, wsDir = null, expectedArch = null;
                bool checkRuntime = false, checkCache = false;
                for (int i = 3; i < a.Length; i++)
                {
                    switch (a[i])
                    {
                        case "--url": url = a[++i]; break;
                        case "--kernel": kernel = a[++i]; break;
                        case "--initramfs": initrd = a[++i]; break;
                        case "--workspace": wsDir = a[++i]; break;
                        case "--arch": expectedArch = a[++i]; break;
                        case "--check-runtime": checkRuntime = true; break;
                        case "--check-cache": checkCache = true; break;
                        default: throw new ArgumentException("unknown capsule verify option: " + a[i]);
                    }
                }
                return Emit(Verify(manifest, url, kernel, initrd, wsDir, checkRuntime, checkCache, expectedArch));
            }
            case "run" when a.Length >= 3:
            {
                string manifest = a[2];
                string? url = null, kernel = null, initrd = null, initrdUrl = null, wsDir = null, blank = null, mode = null;
                uint cpus = 0, ram = 0; int timeout = 0;
                bool adminOptIn = false, json = false;
                for (int i = 3; i < a.Length; i++)
                {
                    switch (a[i])
                    {
                        case "--url": url = a[++i]; break;
                        case "--kernel": kernel = a[++i]; break;
                        case "--initramfs": initrd = a[++i]; break;
                        case "--initramfs-url": initrdUrl = a[++i]; break;
                        case "--workspace": wsDir = a[++i]; break;
                        case "--blank": blank = a[++i]; break;
                        case "--cpus": cpus = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--ram": ram = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--mode": mode = a[++i]; break;
                        case "--timeout": timeout = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                        case "--admin-opt-in": adminOptIn = true; break;
                        case "--json": json = true; break;
                        default: throw new ArgumentException("unknown capsule run option: " + a[i]);
                    }
                }
                return Run(manifest, url, kernel, initrd, initrdUrl, wsDir, blank, cpus, ram, mode, timeout, adminOptIn, json);
            }
            default:
                throw new ArgumentException("unknown capsule action: " + a[1]);
        }
    }
}
