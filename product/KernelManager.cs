// SPDX-License-Identifier: GPL-2.0-or-later
// W3 / F4.2 Dual-slot AI autonomous kernel lab: validated config/patch rebuild, strict PE32+
// CHRXG1/W^X/brand gate, bounded --observe trial boot with custom verification probes, automatic
// rollback to healthy active slot, and persistent diagnostic reason bundles.
// Never modifies the host OS, never overwrites the active stable slot, and keeps zero unsafe C#.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record KernelPeAudit(
    bool Ok,
    string KernelPath,
    string Sha256,
    long Bytes,
    int Sections,
    int WxSections,
    uint Machine,
    string Architecture,
    uint AbiVersion,
    int BrandUnkernelHits,
    string Banner,
    bool ConfigAudited,
    string? ConfigPath);

internal static class KernelManager
{
    const ulong CpuMagic = 0x3247505543505543UL;
    const ulong MmioMagic = 0x334D4D494F435258UL;
    const int MaxPatchBytes = 256 * 1024;
    const int MaxConfigFragBytes = 32 * 1024;

    static readonly HashSet<string> ForbiddenConfigExact = new(StringComparer.Ordinal)
    {
        "PCI", "DRM", "SOUND", "SND", "USB", "ACPI", "IO_URING_ZCRX",
        "MODULES", "KVM", "HYPERV", "XEN",
    };

    static readonly string[] ForbiddenConfigPrefixes =
    [
        "PCI_", "DRM_", "SND_", "USB_", "ACPI_", "KVM_",
    ];

    static readonly HashSet<string> ProtectedCoreConfigs = new(StringComparer.Ordinal)
    {
        "VIRTIO_MMIO", "VIRTIO_CONSOLE", "VIRTIO_BLK", "VIRTIO_NET", "VIRTIO_VSOCKETS", "NET_9P_VIRTIO",
    };

    static readonly string[] ProtectedPatchPaths =
    [
        "arch/wasm/kernel/chrix_",
        "arch/wasm/kernel/vmlinux.lds.S",
        "arch/wasm/Makefile",
        "drivers/virtio/chrix-mmio-access.h",
        "scripts/",
        "Makefile",
    ];

    static readonly string[] ForbiddenPatchTokens =
    [
        "unkernel",
        "LoadLibrary",
        "CreateFileW",
        "WSASocket",
        "NtCreateFile",
    ];

    static string FindRepoRoot()
    {
        string? envRoot = Environment.GetEnvironmentVariable("CHRIX_REPO");
        if (!string.IsNullOrEmpty(envRoot) && File.Exists(Path.Combine(envRoot, "tools", "chrix-kernel.sh")))
            return Path.GetFullPath(envRoot);
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            var cur = new DirectoryInfo(Path.GetFullPath(start));
            for (int depth = 0; cur != null && depth < 8; depth++, cur = cur.Parent)
                if (File.Exists(Path.Combine(cur.FullName, "tools", "chrix-kernel.sh")))
                    return cur.FullName;
        }
        throw new FileNotFoundException("could not locate tools/chrix-kernel.sh (set CHRIX_REPO to Chrix repo root)");
    }

    static string WinToWsl(string winPath)
    {
        string full = Path.GetFullPath(winPath).Replace('\\', '/');
        if (full.Length >= 2 && full[1] == ':')
            return $"/mnt/{char.ToLowerInvariant(full[0])}{full[2..]}";
        return full;
    }

    static int CountAsciiInsensitive(ReadOnlySpan<byte> hay, ReadOnlySpan<byte> lowerNeedle)
    {
        int hits = 0;
        int n = lowerNeedle.Length;
        for (int i = 0; i <= hay.Length - n; i++)
        {
            bool match = true;
            for (int j = 0; j < n; j++)
            {
                byte c = hay[i + j];
                if (c is >= (byte)'A' and <= (byte)'Z') c = (byte)(c + 32);
                if (c != lowerNeedle[j]) { match = false; break; }
            }
            if (match) { hits++; i += n - 1; }
        }
        return hits;
    }

    static string ExtractLinuxBanner(ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> prefix = "Linux version "u8;
        int idx = data.IndexOf(prefix);
        if (idx < 0) return "";
        int end = idx;
        int limit = Math.Min(data.Length, idx + 180);
        while (end < limit && data[end] >= 0x20 && data[end] <= 0x7e) end++;
        return Encoding.ASCII.GetString(data[idx..end]);
    }

    internal static void AuditKernelConfigFile(string configPath)
    {
        string full = Path.GetFullPath(configPath);
        if (!File.Exists(full)) throw new FileNotFoundException("kernel.config not found", full);
        if (File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked kernel.config refused");
        var lines = new HashSet<string>(File.ReadAllLines(full), StringComparer.Ordinal);
        if (!lines.Contains("CONFIG_DEFAULT_HOSTNAME=\"NaiLoong\""))
            throw new InvalidDataException("kernel.config violates default boundary: missing CONFIG_DEFAULT_HOSTNAME=\"NaiLoong\"");
        foreach (string req in ProtectedCoreConfigs)
            if (!lines.Contains($"CONFIG_{req}=y"))
                throw new InvalidDataException($"kernel.config missing required core config: CONFIG_{req}=y");
        foreach (string line in lines)
        {
            if (line.Contains("unkernel", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("kernel.config contains forbidden brand string");
            if (!line.StartsWith("CONFIG_", StringComparison.Ordinal) || !line.EndsWith("=y", StringComparison.Ordinal))
                continue;
            string sym = line[7..^2];
            if (ForbiddenConfigExact.Contains(sym))
                throw new InvalidDataException($"kernel.config enables forbidden §2.4 driver/feature: CONFIG_{sym}=y");
        }
    }

    internal static KernelPeAudit InspectPeKernel(string path, string? expectedArch = null, string? configPath = null)
    {
        string full = Path.GetFullPath(path);
        if (!File.Exists(full)) throw new FileNotFoundException("kernel image not found", full);
        if (File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked kernel image refused");
        var fi = new FileInfo(full);
        if (fi.Length < 4096 || fi.Length > 96L << 20)
            throw new InvalidDataException("kernel PE size out of bounds");

        byte[] data = File.ReadAllBytes(full);
        if (data[0] != (byte)'M' || data[1] != (byte)'Z')
            throw new InvalidDataException("not a PE32+ kernel image (missing MZ header)");
        int peOff = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(0x3c));
        if (peOff < 64 || peOff + 24 > data.Length || !data.AsSpan(peOff, 4).SequenceEqual("PE\0\0"u8))
            throw new InvalidDataException("invalid PE signature");

        ushort peMachine = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 4));
        if (peMachine != 0x8664)
            throw new InvalidDataException($"unexpected PE host machine 0x{peMachine:x4} (expected 0x8664)");
        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 6));
        ushort optSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 20));
        if (numSections == 0 || numSections > 96 || peOff + 24 + optSize + numSections * 40 > data.Length)
            throw new InvalidDataException("invalid PE section table bounds");
        ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 24));
        if (optMagic != 0x020b)
            throw new InvalidDataException($"not a PE32+ optional header (magic=0x{optMagic:x4})");

        int secOff = peOff + 24 + optSize;
        int descFileOff = -1;
        int wxSections = 0;
        for (int i = 0; i < numSections; i++)
        {
            var sec = data.AsSpan(secOff + i * 40, 40);
            uint va = BinaryPrimitives.ReadUInt32LittleEndian(sec[12..]);
            uint rawOff = BinaryPrimitives.ReadUInt32LittleEndian(sec[20..]);
            uint ch = BinaryPrimitives.ReadUInt32LittleEndian(sec[36..]);
            bool isW = (ch & 0x80000000u) != 0;
            bool isX = (ch & 0x20000000u) != 0;
            if (isW && isX) wxSections++;
            if (va == 0x1000 && rawOff + 144 <= (uint)data.Length)
                descFileOff = (int)rawOff;
        }
        if (wxSections != 0)
            throw new InvalidDataException($"kernel PE violates strict W^X boundary ({wxSections} W+X section(s))");
        if (descFileOff < 0 || !data.AsSpan(descFileOff, 8).SequenceEqual("CHRXG1\0\0"u8))
            throw new InvalidDataException("missing CHRXG1 descriptor in kernel PE");

        var desc = data.AsSpan(descFileOff, 144);
        ulong entry = BinaryPrimitives.ReadUInt64LittleEndian(desc[8..]);
        ulong startKernel = BinaryPrimitives.ReadUInt64LittleEndian(desc[16..]);
        ulong kwRun = BinaryPrimitives.ReadUInt64LittleEndian(desc[24..]);
        ulong imgBase = BinaryPrimitives.ReadUInt64LittleEndian(desc[32..]);
        ulong imgEnd = BinaryPrimitives.ReadUInt64LittleEndian(desc[40..]);
        if (imgBase == 0 || imgEnd <= imgBase || imgEnd - imgBase > (96UL << 20)
            || entry < imgBase || entry >= imgEnd || startKernel < imgBase || startKernel >= imgEnd || kwRun < imgBase || kwRun >= imgEnd)
            throw new InvalidDataException("invalid CHRXG1 image address bounds");

        ulong cpuMagic = BinaryPrimitives.ReadUInt64LittleEndian(desc[80..]);
        if (cpuMagic != CpuMagic)
            throw new InvalidDataException($"invalid CHRXG1 CPU magic 0x{cpuMagic:x16}");
        ulong mmioMagic = BinaryPrimitives.ReadUInt64LittleEndian(desc[112..]);
        ulong mmioHook = BinaryPrimitives.ReadUInt64LittleEndian(desc[120..]);
        uint guestMachine = BinaryPrimitives.ReadUInt32LittleEndian(desc[128..]);
        uint abiVer = BinaryPrimitives.ReadUInt32LittleEndian(desc[132..]);
        if (mmioMagic != MmioMagic || mmioHook == 0)
            throw new InvalidDataException("invalid CHRXG1 virtio-mmio descriptor");
        if (abiVer != 1)
            throw new InvalidDataException($"unsupported CHRXG1 ABI version {abiVer}");
        string arch = guestMachine switch
        {
            62u => "amd64",
            183u => "arm64",
            _ => throw new InvalidDataException($"unsupported CHRXG1 guest machine {guestMachine}"),
        };
        if (!string.IsNullOrWhiteSpace(expectedArch) && !arch.Equals(expectedArch, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"kernel ISA mismatch: PE is {arch} (machine={guestMachine}), expected {expectedArch}");

        int brandHits = CountAsciiInsensitive(data, "unkernel"u8);
        if (brandHits != 0)
            throw new InvalidDataException($"kernel PE failed brand hygiene check ({brandHits} forbidden 'unkernel' string(s))");

        bool configAudited = false;
        string? resolvedConfig = null;
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            resolvedConfig = Path.GetFullPath(configPath);
            AuditKernelConfigFile(resolvedConfig);
            configAudited = true;
        }

        string sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(data));
        return new KernelPeAudit(
            true, full, sha, data.Length, numSections, wxSections,
            guestMachine, arch, abiVer, brandHits, ExtractLinuxBanner(data),
            configAudited, resolvedConfig);
    }

    internal static void ValidatePeKernel(string path) => _ = InspectPeKernel(path);

    internal static string[] ValidateConfigLines(IEnumerable<string> rawLines)
    {
        List<string> normalized = [];
        int totalBytes = 0;
        foreach (string raw in rawLines)
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            totalBytes += line.Length + 1;
            if (totalBytes > MaxConfigFragBytes)
                throw new InvalidDataException("kernel config fragment exceeds 32 KiB limit");

            var offMatch = Regex.Match(line, @"^#\s*CONFIG_([A-Z0-9_]{2,64})\s+is not set$", RegexOptions.CultureInvariant);
            if (offMatch.Success)
            {
                string sym = offMatch.Groups[1].Value;
                if (ProtectedCoreConfigs.Contains(sym))
                    throw new InvalidDataException($"config fragment cannot disable protected symbol CONFIG_{sym}");
                normalized.Add($"# CONFIG_{sym} is not set");
                continue;
            }
            if (line.StartsWith('#')) continue;

            var setMatch = Regex.Match(line, @"^(?:CONFIG_)?([A-Z0-9_]{2,64})=(.+)$", RegexOptions.CultureInvariant);
            if (!setMatch.Success)
                throw new InvalidDataException("invalid kernel config entry: " + line);
            string key = setMatch.Groups[1].Value;
            string val = setMatch.Groups[2].Value.Trim();
            if (val.Contains("unkernel", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"forbidden brand string in CONFIG_{key}");
            if (key == "DEFAULT_HOSTNAME" && val != "\"NaiLoong\"")
                throw new InvalidDataException("CONFIG_DEFAULT_HOSTNAME must remain \"NaiLoong\"");
            if (val != "n" && (ForbiddenConfigExact.Contains(key) || ForbiddenConfigPrefixes.Any(p => key.StartsWith(p, StringComparison.Ordinal))))
                throw new InvalidDataException($"forbidden §2.4 kernel config symbol: CONFIG_{key}");
            if (val == "n" && ProtectedCoreConfigs.Contains(key))
                throw new InvalidDataException($"config fragment cannot disable protected symbol CONFIG_{key}");
            bool validVal = val is "y" or "n"
                || Regex.IsMatch(val, @"^(?:0x[0-9a-fA-F]+|[0-9]+)$", RegexOptions.CultureInvariant)
                || (val.Length >= 2 && val[0] == '"' && val[^1] == '"' && val[1..^1].All(c => c >= ' ' && c <= '~' && c != '"' && c != '\\'));
            if (!validVal)
                throw new InvalidDataException($"unsupported config value for CONFIG_{key}: {val}");
            normalized.Add($"CONFIG_{key}={val}");
        }
        return normalized.ToArray();
    }

    internal static (string FullPath, string Sha256, string[] TouchedFiles) ValidatePatchFile(string patchPath)
    {
        string full = Path.GetFullPath(patchPath);
        if (!File.Exists(full)) throw new FileNotFoundException("kernel patch file not found", full);
        if (File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked kernel patch file refused");
        var fi = new FileInfo(full);
        if (fi.Length <= 0 || fi.Length > MaxPatchBytes)
            throw new InvalidDataException($"kernel patch file size must be 1..{MaxPatchBytes} bytes");
        string text = File.ReadAllText(full, Encoding.UTF8);
        if (text.Contains('\0')) throw new InvalidDataException("binary NUL byte in kernel patch refused");
        if (text.Contains("GIT binary patch", StringComparison.Ordinal))
            throw new InvalidDataException("binary git patch refused");

        List<string> touched = [];
        bool sawHunk = false;
        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.StartsWith("@@ ", StringComparison.Ordinal)) sawHunk = true;
            if (line.StartsWith("--- ", StringComparison.Ordinal) || line.StartsWith("+++ ", StringComparison.Ordinal))
            {
                string p = line[4..].Split('\t')[0].Trim();
                if (p == "/dev/null") continue;
                if (p.StartsWith("a/", StringComparison.Ordinal) || p.StartsWith("b/", StringComparison.Ordinal))
                    p = p[2..];
                if (p.Length == 0 || p.StartsWith('/') || p.Contains('\\') || p.Split('/').Any(seg => seg is "" or "." or ".."))
                    throw new InvalidDataException("invalid path in kernel patch: " + p);
                foreach (string prot in ProtectedPatchPaths)
                    if (p.StartsWith(prot, StringComparison.Ordinal))
                        throw new InvalidDataException("kernel patch touches protected boundary file: " + p);
                if (!touched.Contains(p, StringComparer.Ordinal)) touched.Add(p);
            }
            else if (line.StartsWith('+') && !line.StartsWith("+++", StringComparison.Ordinal))
            {
                foreach (string tok in ForbiddenPatchTokens)
                    if (line.Contains(tok, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException($"kernel patch adds forbidden §2.4 pattern '{tok}'");
            }
        }
        if (touched.Count == 0 || !sawHunk)
            throw new InvalidDataException("kernel patch must be a non-empty unified diff with at least one hunk");
        return (full, Program.Hash(full), touched.ToArray());
    }

    internal static object Status(string envName, string? expectedId = null)
    {
        var x = Workspace.Get(envName, expectedId);
        string dir = Workspace.ExistingDir(envName);
        var st = SlotManager.LoadOrDefault(dir);
        var active = st.ActiveSlot == "a" ? st.SlotA : st.SlotB;
        string defaultKernel = x.Architecture == "amd64"
            ? Path.Combine(Path.GetDirectoryName(Program.Runtime)!, "x64", "chrix-kernel.dll")
            : Path.Combine(Program.Runtime, "chrix-kernel.dll");
        if (!File.Exists(defaultKernel)) defaultKernel = Path.Combine(Program.Runtime, "chrix-kernel.dll");
        string effectiveKernel = active?.KernelPath ?? defaultKernel;
        string? effectiveSha = active?.KernelSha256 ?? (File.Exists(defaultKernel) ? Program.Hash(defaultKernel) : null);
        return new
        {
            environment = envName,
            architecture = x.Architecture,
            activeSlot = st.ActiveSlot,
            pendingSlot = st.PendingSlot,
            bootAttemptsLeft = st.BootAttemptsLeft,
            lastRollbackReason = st.LastRollbackReason,
            activeKernelPath = effectiveKernel,
            activeKernelSha256 = effectiveSha,
            defaultCpus = x.DefaultCpus is >= 1 and <= 8 ? x.DefaultCpus : 1U,
            slotA = st.SlotA,
            slotB = st.SlotB,
        };
    }

    internal static object Rebuild(
        string arch = "amd64",
        bool xfp4 = true,
        bool smp = true,
        string? outDir = null,
        string? buildSlot = null,
        string profile = "standard",
        string ioUring = "auto",
        string[]? configEntries = null,
        string? configFragFile = null,
        string? patchFile = null)
    {
        if (arch is not ("amd64" or "arm64")) throw new ArgumentException("arch must be amd64 or arm64");
        if (profile is not ("standard" or "containers")) throw new ArgumentException("profile must be standard or containers");
        if (ioUring is not ("auto" or "0" or "1")) throw new ArgumentException("io-uring must be auto, 0, or 1");
        if (!string.IsNullOrEmpty(buildSlot) && !Regex.IsMatch(buildSlot, "^[a-z][a-z0-9-]{0,31}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("invalid build slot name");

        List<string> rawCfg = [];
        if (!string.IsNullOrWhiteSpace(configFragFile))
        {
            string cf = Path.GetFullPath(configFragFile);
            if (!File.Exists(cf)) throw new FileNotFoundException("config fragment file not found", cf);
            if (File.GetAttributes(cf).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked config fragment refused");
            rawCfg.AddRange(File.ReadAllLines(cf, Encoding.UTF8));
        }
        if (configEntries != null) rawCfg.AddRange(configEntries);
        string[] validatedCfg = ValidateConfigLines(rawCfg);

        (string FullPath, string Sha256, string[] TouchedFiles)? patchInfo = null;
        if (!string.IsNullOrWhiteSpace(patchFile))
            patchInfo = ValidatePatchFile(patchFile);

        string repo = FindRepoRoot();
        string profTag = profile == "standard" ? "" : $"-{profile}";
        string dest = Path.GetFullPath(outDir ?? Path.Combine(repo, ".work", "kernel-rebuild", $"{arch}{profTag}-{(xfp4 ? "xfp4" : "xfp3")}-{(smp ? "smp" : "up")}"));
        Directory.CreateDirectory(dest);

        string? stagedFragWin = null;
        if (validatedCfg.Length > 0)
        {
            stagedFragWin = Path.Combine(dest, "exp-config.frag");
            File.WriteAllText(stagedFragWin, string.Join('\n', validatedCfg) + "\n", new UTF8Encoding(false));
        }

        string wslScript = WinToWsl(Path.Combine(repo, "tools", "chrix-kernel.sh"));
        string wslOut = WinToWsl(dest);
        string g01Work = Environment.GetEnvironmentVariable("G01_WORK") ?? "/home/sushi/.cache/chrix-native-dec08a";
        string slotArg = string.IsNullOrEmpty(buildSlot) ? "" : $"CHRIX_BUILD_SLOT='{buildSlot}' ";
        string fragArg = stagedFragWin == null ? "" : $"CHRIX_CONFIG_FRAG='{WinToWsl(stagedFragWin)}' ";
        string patchArg = patchInfo == null ? "" : $"CHRIX_KERNEL_PATCH='{WinToWsl(patchInfo.Value.FullPath)}' ";
        string bashCmd = $"G01_WORK='{g01Work}' CHRIX_ISA='{arch}' CHRIX_KERNEL_PROFILE='{profile}' CHRIX_IO_URING='{ioUring}' CHRIX_X64_XFP4='{(xfp4 ? "1" : "0")}' CHRIX_SMP='{(smp ? "1" : "0")}' {slotArg}{fragArg}{patchArg}bash '{wslScript}' '{wslOut}'";

        var sw = Stopwatch.StartNew();
        var si = new ProcessStartInfo("wsl")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        si.ArgumentList.Add("--");
        si.ArgumentList.Add("bash");
        si.ArgumentList.Add("-lc");
        si.ArgumentList.Add(bashCmd);
        using var p = Process.Start(si) ?? throw new IOException("failed to launch WSL kernel builder");
        var outTask = Task.Run(() => p.StandardOutput.ReadToEnd());
        var errTask = Task.Run(() => p.StandardError.ReadToEnd());
        p.WaitForExit();
        string stdout = outTask.GetAwaiter().GetResult();
        string stderr = errTask.GetAwaiter().GetResult();
        sw.Stop();
        if (p.ExitCode != 0)
            throw new IOException($"kernel rebuild failed (rc={p.ExitCode}): {(stderr + "\n" + stdout).Trim()}");

        string builtKernel = Path.Combine(dest, "chrix-kernel.dll");
        string builtConfig = Path.Combine(dest, "kernel.config");
        var peAudit = InspectPeKernel(builtKernel, arch, File.Exists(builtConfig) ? builtConfig : null);
        return new
        {
            ok = true,
            architecture = arch,
            profile,
            ioUring,
            xfp4,
            smp,
            kernelPath = builtKernel,
            configPath = File.Exists(builtConfig) ? builtConfig : null,
            sha256 = peAudit.Sha256,
            bytes = peAudit.Bytes,
            buildSec = Math.Round(sw.Elapsed.TotalSeconds, 2),
            configEntries = validatedCfg,
            patchSha256 = patchInfo?.Sha256,
            patchFiles = patchInfo?.TouchedFiles ?? [],
            peAudit,
        };
    }

    internal static object Stage(string envName, string kernelFile, string label = "kernel-trial", uint? cpus = null, int attempts = 1, string? cmdlineExtra = null)
    {
        string full = Path.GetFullPath(kernelFile);
        if (!File.Exists(full)) throw new FileNotFoundException("candidate kernel not found", full);
        return SlotManager.Stage(envName, null, cmdlineExtra, null, label, attempts, full, cpus);
    }

    static string DiagnosticsRoot(string envName) => Path.Combine(Workspace.ExistingDir(envName), "diagnostics");

    static string SanitizeBundleToken(string raw)
    {
        var sb = new StringBuilder(32);
        foreach (char c in raw)
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_') { sb.Append(char.ToLowerInvariant(c)); if (sb.Length >= 24) break; }
        return sb.Length == 0 ? "exp" : sb.ToString();
    }

    static string WriteDiagnosticBundle(
        string envName,
        string label,
        object summary,
        string consoleLog,
        string stderrLog,
        string[]? configEntries,
        string? patchFile)
    {
        string root = DiagnosticsRoot(envName);
        Directory.CreateDirectory(root);
        if (File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked diagnostics directory refused");
        string id = $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{SanitizeBundleToken(label)}-{Guid.NewGuid().ToString("N")[..6]}";
        string dir = Path.Combine(root, id);
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "summary.json"), JsonSerializer.SerializeToUtf8Bytes(summary, Workspace.Json));
        File.WriteAllText(Path.Combine(dir, "console.log"), consoleLog, new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(dir, "stderr.log"), stderrLog, new UTF8Encoding(false));
        if (configEntries is { Length: > 0 })
            File.WriteAllText(Path.Combine(dir, "config-frag.txt"), string.Join('\n', configEntries) + "\n", new UTF8Encoding(false));
        if (!string.IsNullOrWhiteSpace(patchFile) && File.Exists(patchFile))
            File.Copy(patchFile, Path.Combine(dir, "patch.diff"), true);
        return id;
    }

    internal static object ListDiagnostics(string envName, string? expectedId = null)
    {
        _ = Workspace.Get(envName, expectedId);
        string root = DiagnosticsRoot(envName);
        List<object> items = [];
        if (!Directory.Exists(root)) return items;
        if (File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked diagnostics directory refused");
        foreach (string d in Directory.EnumerateDirectories(root).OrderByDescending(s => s, StringComparer.Ordinal).Take(32))
        {
            string id = Path.GetFileName(d);
            string sf = Path.Combine(d, "summary.json");
            if (!File.Exists(sf)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllBytes(sf));
                var r = doc.RootElement;
                items.Add(new
                {
                    bundleId = id,
                    path = d,
                    verdict = r.TryGetProperty("verdict", out var v) ? v.GetString() : null,
                    reason = r.TryGetProperty("reason", out var rs) ? rs.GetString() : null,
                    label = r.TryGetProperty("label", out var lb) ? lb.GetString() : null,
                    createdUtc = File.GetLastWriteTimeUtc(sf).ToString("O"),
                });
            }
            catch (Exception e) when (e is IOException or JsonException) { }
        }
        return items;
    }

    internal static object ReadDiagnostic(string envName, string bundleId, string? expectedId = null)
    {
        _ = Workspace.Get(envName, expectedId);
        if (!Regex.IsMatch(bundleId, "^[a-z0-9_-]{4,80}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("invalid diagnostic bundle id");
        string dir = Path.Combine(DiagnosticsRoot(envName), bundleId);
        if (!Directory.Exists(dir)) throw new DirectoryNotFoundException("diagnostic bundle not found: " + bundleId);
        if (File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked bundle refused");
        string sf = Path.Combine(dir, "summary.json");
        var summary = JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(sf));
        string consoleTail = File.Exists(Path.Combine(dir, "console.log")) ? TailText(File.ReadAllText(Path.Combine(dir, "console.log")), 2048) : "";
        string stderrTail = File.Exists(Path.Combine(dir, "stderr.log")) ? TailText(File.ReadAllText(Path.Combine(dir, "stderr.log")), 2048) : "";
        return new { bundleId, path = dir, summary, consoleTail, stderrTail };
    }

    static string TailText(string s, int maxChars) => s.Length <= maxChars ? s : s[^maxChars..];

    internal static object ParseTraceSummary(string consoleText, string stderrText, JsonElement? observeSnapshot)
    {
        string? linuxBanner = null, quiesceLine = null, brokerLine = null, x64Stats = null;
        JsonElement? devicesJson = null;
        foreach (string raw in (consoleText + "\n" + stderrText).Split('\n'))
        {
            string l = raw.Trim();
            if (linuxBanner == null && l.Contains("Linux version ", StringComparison.Ordinal))
                linuxBanner = l;
            if (l.StartsWith("[quiesce] ", StringComparison.Ordinal)) quiesceLine = l;
            else if (l.StartsWith("[broker] ", StringComparison.Ordinal)) brokerLine = l;
            else if (l.StartsWith("[x64-stats] ", StringComparison.Ordinal)) x64Stats = l;
            else if (l.StartsWith("[devices] ", StringComparison.Ordinal))
            {
                try { devicesJson = JsonSerializer.Deserialize<JsonElement>(l[10..]); } catch (JsonException) { }
            }
        }
        return new
        {
            linuxBanner,
            observe = observeSnapshot,
            quiesce = quiesceLine,
            broker = brokerLine,
            x64Stats,
            devices = devicesJson,
        };
    }

    internal static (int ExitCode, object Result) Swap(
        string envName,
        string? kernelFile,
        bool rebuild = false,
        bool xfp4 = true,
        bool smp = true,
        uint? cpus = null,
        string mode = "jit",
        string verifyCmd = "uname -a && nproc",
        int timeoutSeconds = 45,
        string label = "agent-kernel-swap",
        string profile = "standard",
        string ioUring = "auto",
        string? cmdlineExtra = null,
        string[]? configEntries = null,
        string? configFragFile = null,
        string? patchFile = null,
        string? buildSlot = null,
        bool autoCommit = true,
        string? expectedId = null)
        => Experiment(envName, kernelFile, rebuild, xfp4, smp, cpus, mode, verifyCmd, timeoutSeconds, label, profile, ioUring, cmdlineExtra, configEntries, configFragFile, patchFile, buildSlot, autoCommit, expectedId);

    internal static (int ExitCode, object Result) Experiment(
        string envName,
        string? kernelFile,
        bool rebuild = false,
        bool xfp4 = true,
        bool smp = true,
        uint? cpus = null,
        string mode = "jit",
        string verifyCmd = "uname -a && nproc",
        int timeoutSeconds = 45,
        string label = "agent-kernel-exp",
        string profile = "standard",
        string ioUring = "auto",
        string? cmdlineExtra = null,
        string[]? configEntries = null,
        string? configFragFile = null,
        string? patchFile = null,
        string? buildSlot = null,
        bool autoCommit = false,
        string? expectedId = null)
    {
        var inst = Workspace.Get(envName, expectedId);
        if (mode is not ("jit" or "interp")) throw new ArgumentException("mode must be jit or interp");
        if (string.IsNullOrWhiteSpace(verifyCmd)) throw new ArgumentException("verifyCmd cannot be empty");

        // Pre-validate config/patch inputs before touching WSL or slots.
        List<string> rawCfg = [];
        if (!string.IsNullOrWhiteSpace(configFragFile))
        {
            string cf = Path.GetFullPath(configFragFile);
            if (!File.Exists(cf)) throw new FileNotFoundException("config fragment file not found", cf);
            if (File.GetAttributes(cf).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked config fragment refused");
            rawCfg.AddRange(File.ReadAllLines(cf, Encoding.UTF8));
        }
        if (configEntries != null) rawCfg.AddRange(configEntries);
        string[] validatedCfg = ValidateConfigLines(rawCfg);
        if (!string.IsNullOrWhiteSpace(patchFile)) _ = ValidatePatchFile(patchFile);

        string? candidatePath = kernelFile;
        object? rebuildInfo = null;
        string? candidateConfigPath = null;
        var totalSw = Stopwatch.StartNew();

        if (rebuild)
        {
            string effSlot = string.IsNullOrEmpty(buildSlot) ? "exp-" + SanitizeBundleToken(label) : buildSlot;
            if (effSlot.Length > 32) effSlot = effSlot[..32].TrimEnd('-');
            var rb = Rebuild(inst.Architecture, xfp4, smp, buildSlot: effSlot, profile: profile, ioUring: ioUring, configEntries: validatedCfg, patchFile: patchFile);
            rebuildInfo = rb;
            var el = JsonSerializer.SerializeToElement(rb);
            candidatePath = el.GetProperty("kernelPath").GetString();
            candidateConfigPath = el.TryGetProperty("configPath", out var cp) && cp.ValueKind == JsonValueKind.String ? cp.GetString() : null;
        }
        if (string.IsNullOrEmpty(candidatePath))
            throw new ArgumentException("kernel experiment/swap requires a candidate KERNEL_DLL path or --rebuild");

        // Strict PE32+ CHRXG1 / W^X / ISA / brand gate BEFORE staging into inactive slot.
        KernelPeAudit peAudit;
        try
        {
            string? siblingCfg = candidateConfigPath;
            if (siblingCfg == null)
            {
                string guess = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(candidatePath)) ?? "", "kernel.config");
                if (File.Exists(guess)) siblingCfg = guess;
            }
            peAudit = InspectPeKernel(candidatePath, inst.Architecture, siblingCfg);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or FileNotFoundException)
        {
            string why = "candidate kernel rejected by PE gate: " + ex.Message;
            var rolled = SlotManager.Rollback(envName, why, switchToPreviousIfCommitted: false);
            var diagSummary = new
            {
                verdict = "rejected-preflight",
                environment = envName,
                label,
                reason = why,
                candidatePath = Path.GetFullPath(candidatePath),
                configEntries = validatedCfg,
                patchFile,
                rollback = rolled,
                o1GateStatus = "pending-o1-signoff-local-trusted-samples-only",
            };
            string bundleId = WriteDiagnosticBundle(envName, label, diagSummary, "", why + "\n", validatedCfg, patchFile);
            return (1, new
            {
                swapped = false,
                committed = false,
                rolledBack = true,
                verdict = "rejected-preflight",
                environment = envName,
                reason = why,
                trialSec = Math.Round(totalSw.Elapsed.TotalSeconds, 2),
                diagnosticBundle = bundleId,
                diagnosticPath = Path.Combine(DiagnosticsRoot(envName), bundleId),
                rollback = rolled,
                rebuild = rebuildInfo,
            });
        }

        // Stage verified candidate into inactive A/B slot (active healthy slot is never overwritten).
        var staged = SlotManager.Stage(envName, null, cmdlineExtra, null, label, attempts: 1, kernelFile: candidatePath, cpus: cpus);
        string exe = Environment.ProcessPath ?? throw new IOException("missing chrix executable path");
        var (brokerElevated, _) = HostCapabilities.QueryElevation();
        int clampedTimeout = Math.Clamp(timeoutSeconds, 10, 180);

        var si = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (Path.GetFileName(exe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            si.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "chrix.dll"));
        si.ArgumentList.Add("start");
        si.ArgumentList.Add(envName);
        si.ArgumentList.Add(mode);
        si.ArgumentList.Add("--observe");
        si.ArgumentList.Add("--timeout");
        si.ArgumentList.Add((clampedTimeout + 15).ToString(CultureInfo.InvariantCulture));
        if (brokerElevated) si.ArgumentList.Add("--admin-opt-in");
        if (inst.Architecture == "amd64") { si.ArgumentList.Add("--init"); si.ArgumentList.Add("chrix"); }
        if (cpus.HasValue) { si.ArgumentList.Add("--cpus"); si.ArgumentList.Add(cpus.Value.ToString(CultureInfo.InvariantCulture)); }

        string? verifyOut = null;
        int? verifyExit = null;
        string? failReason = null;
        JsonElement? observeSnapshot = null;
        double? readyMs = null;

        var trialSw = Stopwatch.StartNew();
        using var proc = Process.Start(si) ?? throw new IOException("failed to start trial boot process");
        var logLines = new List<string>();
        var errTask = Task.Run(() => proc.StandardError.ReadToEnd());
        var outTask = Task.Run(() =>
        {
            string? line;
            while ((line = proc.StandardOutput.ReadLine()) != null)
                lock (logLines) logLines.Add(line);
        });
        try
        {
            long deadline = Environment.TickCount64 + clampedTimeout * 1000L;
            bool ready = false;
            while (Environment.TickCount64 < deadline)
            {
                if (proc.HasExited)
                {
                    failReason = $"trial boot exited early (exit={proc.ExitCode})";
                    break;
                }
                try
                {
                    var probe = Workspace.Call(envName, new("exec", verifyCmd, Timeout: Math.Min(30, clampedTimeout)), expectedId: inst.Id);
                    verifyExit = probe.Exit;
                    verifyOut = Encoding.UTF8.GetString(Convert.FromBase64String(probe.Base64)).Trim();
                    readyMs = Math.Round(trialSw.Elapsed.TotalMilliseconds, 1);
                    try
                    {
                        var obs = Workspace.Call(envName, new("observe", "", Timeout: 5), expectedId: inst.Id);
                        if (obs.Exit == 0 && !string.IsNullOrEmpty(obs.Base64))
                            observeSnapshot = JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(obs.Base64));
                    }
                    catch { }
                    if (probe.Exit == 0)
                    {
                        ready = true;
                        break;
                    }
                    failReason = $"trial verification command returned exit={probe.Exit}";
                    break;
                }
                catch
                {
                    Thread.Sleep(250);
                }
            }
            if (!ready && failReason == null)
                failReason = $"trial boot timed out after {clampedTimeout}s";

            if (ready)
            {
                try { Workspace.Stop(envName); } catch { }
                if (!proc.WaitForExit(20000)) { try { proc.Kill(true); } catch { } }
                if (proc.ExitCode != 0)
                    failReason = $"trial guest poweroff returned exit={proc.ExitCode}";
            }
            else
            {
                try { Workspace.Stop(envName); } catch { }
                if (!proc.WaitForExit(5000)) { try { proc.Kill(true); } catch { } }
                proc.WaitForExit(5000);
            }
        }
        finally
        {
            try { errTask.Wait(3000); } catch { }
            try { outTask.Wait(3000); } catch { }
        }
        trialSw.Stop();
        totalSw.Stop();

        string consoleText;
        lock (logLines) consoleText = string.Join('\n', logLines);
        string stderrText = errTask.IsCompletedSuccessfully ? errTask.Result : "";
        var trace = ParseTraceSummary(consoleText, stderrText, observeSnapshot);

        if (failReason == null)
        {
            object? committed = autoCommit ? SlotManager.Commit(envName) : null;
            string verdict = autoCommit ? "passed-committed" : "passed-pending-commit";
            var summaryObj = new
            {
                verdict,
                environment = envName,
                label,
                autoCommit,
                bootToReadyMs = readyMs,
                trialSec = Math.Round(trialSw.Elapsed.TotalSeconds, 2),
                verifyCmd,
                verifyExit,
                verifyOutput = verifyOut,
                peAudit,
                trace,
                configEntries = validatedCfg,
                patchFile,
                staged,
                commit = committed,
                rebuild = rebuildInfo,
            };
            string bundleId = WriteDiagnosticBundle(envName, label, summaryObj, consoleText, stderrText, validatedCfg, patchFile);
            return (0, new
            {
                swapped = autoCommit,
                committed = autoCommit,
                verified = true,
                rolledBack = false,
                verdict,
                environment = envName,
                verifyOutput = verifyOut,
                bootToReadyMs = readyMs,
                trialSec = Math.Round(trialSw.Elapsed.TotalSeconds, 2),
                peAudit,
                trace,
                diagnosticBundle = bundleId,
                diagnosticPath = Path.Combine(DiagnosticsRoot(envName), bundleId),
                staged,
                commit = committed,
                rebuild = rebuildInfo,
            });
        }
        else
        {
            var rolled = SlotManager.Rollback(envName, failReason, switchToPreviousIfCommitted: false);
            var summaryObj = new
            {
                verdict = "failed-rolled-back",
                environment = envName,
                label,
                reason = failReason,
                bootToReadyMs = readyMs,
                trialSec = Math.Round(trialSw.Elapsed.TotalSeconds, 2),
                verifyCmd,
                verifyExit,
                verifyOutput = verifyOut,
                peAudit,
                trace,
                configEntries = validatedCfg,
                patchFile,
                staged,
                rollback = rolled,
                rebuild = rebuildInfo,
            };
            string bundleId = WriteDiagnosticBundle(envName, label, summaryObj, consoleText, stderrText, validatedCfg, patchFile);
            return (1, new
            {
                swapped = false,
                committed = false,
                verified = false,
                rolledBack = true,
                verdict = "failed-rolled-back",
                environment = envName,
                reason = failReason,
                verifyOutput = verifyOut,
                trialSec = Math.Round(trialSw.Elapsed.TotalSeconds, 2),
                stderrTail = TailText(stderrText, 600).Trim(),
                peAudit,
                trace,
                diagnosticBundle = bundleId,
                diagnosticPath = Path.Combine(DiagnosticsRoot(envName), bundleId),
                staged,
                rollback = rolled,
                rebuild = rebuildInfo,
            });
        }
    }
}
