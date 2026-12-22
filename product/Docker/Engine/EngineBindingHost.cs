// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

namespace Chrix.Product;

// Explicit privileged-owner seams, not a second resource registry. The daemon
// supplies these operations from the current P1 broker/permission authority;
// there is deliberately no fallback to host TCP, Desktop, or arbitrary exec.
internal sealed record EngineHostServices(
    Func<CancellationToken, ValueTask<EngineBinding?>> Current,
    Func<EngineBinding, EngineMount, CancellationToken, ValueTask<EngineShare>> OpenShare,
    Func<EngineBinding, IReadOnlyList<EngineShare>, CancellationToken, ValueTask> RemoveShares,
    Func<EngineBinding, EngineShare, CancellationToken, ValueTask> CheckShare,
    Func<EngineBinding, string, CancellationToken, ValueTask<EnginePublication[]>> ListPorts,
    Func<EngineBinding, string, EnginePort[], CancellationToken, ValueTask<EngineReservation>> ReservePorts,
    Func<EngineBinding, string, CancellationToken, ValueTask> RemovePorts);

internal sealed class EngineBindingHost(EngineHostServices services) : EngineHost
{
    internal override async ValueTask<EngineBinding?> Resolve(CancellationToken ct)
    {
        var binding = await services.Current(ct);
        if (binding == null) return null;
        if (!Guid.TryParseExact(binding.InstanceId, "N", out var id) || id == Guid.Empty ||
            !Guid.TryParseExact(binding.RunId, "N", out var run) || run == Guid.Empty || binding.BrokerPid <= 0 ||
            string.IsNullOrWhiteSpace(binding.Name) || !Path.IsPathFullyQualified(binding.StateDirectory) || binding.Architecture is not ("amd64" or "arm64"))
            throw new IOException("invalid trusted Docker broker binding");
        return binding;
    }
    internal override async ValueTask<EngineShare> Share(EngineBinding m, EngineMount mount, CancellationToken ct)
    { await Require(m, ct); return await services.OpenShare(m, mount, ct); }
    internal override ValueTask ReleaseShares(EngineBinding m, IReadOnlyList<EngineShare> shares, CancellationToken ct) =>
        services.RemoveShares(m, shares, ct); // owner checks stale-generation revocation by reference, never name
    internal override async ValueTask RequireShare(EngineBinding m, EngineShare share, CancellationToken ct)
    { await Require(m, ct); await services.CheckShare(m, share, ct); }
    internal override async ValueTask<EnginePublication[]> Publications(EngineBinding m, string id, CancellationToken ct)
    { await Require(m, ct); return await services.ListPorts(m, id, ct); }
    internal override async ValueTask<EngineReservation> Reserve(EngineBinding m, string id, EnginePort[] plans, CancellationToken ct)
    { await Require(m, ct); return new GenerationReservation(this, m, await services.ReservePorts(m, id, plans, ct)); }
    internal override ValueTask Unpublish(EngineBinding m, string id, CancellationToken ct) => services.RemovePorts(m, id, ct);
    async ValueTask Require(EngineBinding m, CancellationToken ct)
    {
        var active = await Resolve(ct);
        if (active == null || active.Scope != m.Scope || active.BrokerPid != m.BrokerPid || active.Architecture != m.Architecture)
            throw new EngineHttpFault(503, "the authorized engine run is no longer current");
    }
    sealed class GenerationReservation(EngineBindingHost owner, EngineBinding m, EngineReservation inner) : EngineReservation
    {
        internal override async ValueTask Commit(CancellationToken ct) { await owner.Require(m, ct); await inner.Commit(ct); }
        public override ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}

// Recheck the independent pins at explicit provisioning time before registering
// an engine profile. The running policy is pinned to this exact set, not to
// filenames or a flag supplied by a Docker client.
internal sealed record EngineAssetIdentity(string BuildId, string KernelSha256, string OverlaySha256, string ManifestSha256)
{
    internal static EngineAssetIdentity Verify(string manifestPath, string manifestPin, string provenancePath, string provenancePin,
        string kernelPath, string architecture, uint cpus)
    {
        if (architecture is not ("amd64" or "arm64")) throw new ArgumentException("unsupported Docker Engine guest architecture");
        string manifestFile = Path.GetFullPath(manifestPath);
        string directory = Path.GetDirectoryName(manifestFile) ?? throw new IOException("invalid engine asset directory");
        using var manifest = ReadPinned(manifestFile, manifestPin);
        using var evidence = ReadPinned(provenancePath, provenancePin);
        var a = manifest.RootElement;
        var p = evidence.RootElement;
        string build = p.GetProperty("buildId").GetString() ?? "";
        if (a.GetProperty("Version").GetInt32() != 1 || a.GetProperty("Architecture").GetString() != architecture ||
            (a.TryGetProperty("ForeignAbis", out var foreign) && foreign.GetBoolean()) ||
            p.GetProperty("architecture").GetString() != architecture || p.GetProperty("kernelProfile").GetString() != "containers" ||
            p.GetProperty("fixtureManifestSha256").GetString() != manifestPin || build.Length != 12 || !build.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
            throw new IOException("engine asset profile or provenance mismatch");
        foreach (string role in new[] { "Root", "Initrd", "Blank" })
        {
            var name = a.GetProperty(role).GetString();
            if (string.IsNullOrEmpty(name) || name != Path.GetFileName(name) || name.Contains(':') || name is "." or "..")
                throw new IOException("invalid pinned engine asset name");
            CheckFile(Path.Combine(directory, name), a.GetProperty(role + "Sha").GetString());
        }
        VerifyGuestInitrd(Path.Combine(directory, a.GetProperty("Initrd").GetString()!), architecture);
        string kernel = p.GetProperty("kernelSha256").GetString() ?? "";
        VerifyKernel(kernelPath, kernel, architecture, cpus);
        return new(build, kernel, a.GetProperty("BlankSha").GetString()!, manifestPin);
    }

    internal static void VerifyKernel(string file, string? pin, string architecture, uint cpus)
    {
        uint expected = architecture switch
        {
            "amd64" => 62u,
            "arm64" => 183u,
            _ => throw new ArgumentException("unsupported Docker kernel architecture"),
        };
        using var stream = Open(file);
        if (Convert.ToHexStringLower(SHA256.HashData(stream)) != pin)
            throw new IOException("Docker kernel digest mismatch");
        stream.Position = 0;
        try
        {
            using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen);
            var headers = pe.PEHeaders;
            var sections = headers.SectionHeaders;
            if (headers.CoffHeader.Machine != Machine.Amd64 || headers.PEHeader?.Magic != PEMagic.PE32Plus ||
                sections.Length == 0 || sections[0].Name != ".chrix" || sections[0].VirtualAddress != 0x1000 ||
                sections.Count(section => section.Name == ".chrix") != 1) throw new IOException("invalid Chrix kernel descriptor section");
            var section = sections[0];
            if (section.VirtualSize < 136 || section.SizeOfRawData < 136 || section.PointerToRawData < 1 ||
                (long)section.PointerToRawData + section.SizeOfRawData > stream.Length) throw new IOException("truncated Chrix kernel descriptor");
            Span<byte> descriptor = stackalloc byte[136];
            stream.Position = section.PointerToRawData;
            stream.ReadExactly(descriptor);
            // Both guest ISAs use an x64-host PE; the executed guest ISA lives in the native ABI descriptor.
            if (!descriptor[..8].SequenceEqual("CHRXG1\0\0"u8) || BinaryPrimitives.ReadUInt64LittleEndian(descriptor[112..]) != 0x334d4d494f435258UL ||
                BinaryPrimitives.ReadUInt32LittleEndian(descriptor[128..]) != expected ||
                BinaryPrimitives.ReadUInt32LittleEndian(descriptor[132..]) != 1u) throw new IOException("Docker kernel guest architecture or ABI mismatch");
            if (expected == 183u)
            {
                // ARM64 Docker placements use live boot with the guest's KW_PARK continuation ABI.
                Span<byte> live = stackalloc byte[40];
                if (section.VirtualSize < descriptor.Length + live.Length || section.SizeOfRawData < descriptor.Length + live.Length)
                    throw new IOException("ARM64 Docker kernel is missing its live ABI descriptor");
                stream.ReadExactly(live);
                if (!live[..8].SequenceEqual("CHRXARP1"u8) || BinaryPrimitives.ReadUInt64LittleEndian(live[8..]) == 0 ||
                    BinaryPrimitives.ReadUInt64LittleEndian(live[16..]) == 0 || BinaryPrimitives.ReadUInt64LittleEndian(live[24..]) == 0 ||
                    BinaryPrimitives.ReadUInt64LittleEndian(live[32..]) is < 1 or > 8)
                    throw new IOException("invalid ARM64 Docker kernel live ABI descriptor");
                if (cpus > BinaryPrimitives.ReadUInt64LittleEndian(live[32..]))
                    throw new IOException("ARM64 Docker kernel does not support the configured vCPU count");
            }
        }
        catch (BadImageFormatException error) { throw new IOException("invalid Docker kernel package", error); }
    }
    internal static void VerifyGuestInitrd(string path, string architecture)
    {
        if (architecture != "arm64") return;
        using var stream = Open(path);
        if (stream.Length is < 110 or > 64 * 1024 * 1024) throw new IOException("invalid ARM64 Docker initramfs size");
        Span<byte> header = stackalloc byte[110];
        Span<byte> name = stackalloc byte[1024];
        Span<byte> elf = stackalloc byte[64];
        // /init is a script. Its shebang interpreter and the vsock agent must be native.
        var required = new HashSet<string>(StringComparer.Ordinal) { "bin/busybox", "chrix-agent" };
        var files = new HashSet<string>(StringComparer.Ordinal);
        static long Align(long value) => (value + 3) & ~3L;
        static uint Hex(ReadOnlySpan<byte> field)
        {
            if (!uint.TryParse(field, System.Globalization.NumberStyles.AllowHexSpecifier,
                    System.Globalization.CultureInfo.InvariantCulture, out uint value)) throw new IOException("invalid ARM64 initramfs field");
            return value;
        }
        while (stream.Position < stream.Length)
        {
            if (stream.Length - stream.Position < header.Length) throw new IOException("truncated ARM64 initramfs header");
            stream.ReadExactly(header);
            if (!header[..6].SequenceEqual("070701"u8)) throw new IOException("ARM64 Docker requires an uncompressed newc initramfs");
            uint nameLength = Hex(header.Slice(94, 8));
            uint bytes = Hex(header.Slice(54, 8));
            uint mode = Hex(header.Slice(14, 8));
            if (nameLength < 2 || nameLength > name.Length) throw new IOException("invalid ARM64 initramfs entry name");
            if (stream.Length - stream.Position < nameLength) throw new IOException("truncated ARM64 initramfs entry name");
            var leaf = name[..(int)nameLength];
            stream.ReadExactly(leaf);
            if (leaf[^1] != 0 || leaf[..^1].Contains((byte)0)) throw new IOException("invalid ARM64 initramfs entry name");
            string entry = System.Text.Encoding.UTF8.GetString(leaf[..^1]);
            if (entry.StartsWith("./", StringComparison.Ordinal)) entry = entry[2..];
            long start = Align(stream.Position), end = Align(start + bytes);
            if (end > stream.Length) throw new IOException("truncated ARM64 initramfs");
            if (entry == "TRAILER!!!")
            {
                if (bytes != 0 || required.Count != 0 || !files.Contains("init"))
                    throw new IOException("ARM64 initramfs is missing init, its interpreter, or the control agent");
                stream.Position = end;
                for (int next; (next = stream.ReadByte()) != -1;)
                    if (next != 0) throw new IOException("unexpected data after ARM64 initramfs trailer");
                return;
            }
            if (!files.Add(entry) || files.Count > 4096) throw new IOException("duplicate or excessive ARM64 initramfs entries");
            if (required.Remove(entry))
            {
                if (bytes < elf.Length || (mode & 0xf000) != 0x8000 || (mode & 0x49) == 0)
                    throw new IOException("ARM64 initramfs requires executable native " + entry);
                stream.Position = start;
                stream.ReadExactly(elf);
                if (!elf[..6].SequenceEqual("\u007fELF\u0002\u0001"u8) || BinaryPrimitives.ReadUInt16LittleEndian(elf[18..]) != 183)
                    throw new IOException("wrong ELF architecture for ARM64 initramfs " + entry);
            }
            stream.Position = end;
        }
        throw new IOException("ARM64 initramfs is missing its trailer");
    }

    internal static JsonDocument ReadPinned(string file, string pin)
    {
        using var s = Open(file);
        if (s.Length is <= 0 or > 262144) throw new IOException("engine metadata outside bounded size");
        byte[] raw = new byte[s.Length];
        s.ReadExactly(raw);
        if (Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(raw)) != pin)
            throw new IOException("engine metadata digest mismatch");
        return JsonDocument.Parse(raw, new JsonDocumentOptions { AllowDuplicateProperties = false });
    }
    static void CheckFile(string path, string? pin)
    {
        using var s = Open(path);
        if (Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(s)) != pin) throw new IOException("engine asset digest mismatch");
    }
    static FileStream Open(string file)
    {
        string path = Path.GetFullPath(file);
        for (string? p = path; p != null; p = Path.GetDirectoryName(p))
            if ((File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0) throw new IOException("engine assets must not traverse reparse points");
        return File.OpenRead(path);
    }
}
