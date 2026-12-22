// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// Host -> guest file drop over the machine's already approved live 9P share.
// Authority comes only from the sealed grant registry plus the active share binding of
// this broker run. A drop never creates a share, never shares a source parent directory
// and returns only guest-visible paths. The display lease identity and relay epoch bind
// each request to the current presenter generation.
internal static class WaylandDrop
{
    internal const int MaxFiles = 16, MaxPathChars = 1024;
    internal const long MaxFileBytes = 64L * 1024 * 1024, MaxTotalBytes = 128L * 1024 * 1024;
    const string DropFolder = "drop";
    const int MaxNameChars = 120;
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };
    static readonly Regex ReservedLeaf = new(@"\A(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    sealed record Request(string? InstanceId, string? RunId, string? Lease, string? Epoch, string[]? Files);
    sealed record Delivered(string Name, string GuestPath, long Bytes);
    sealed record Skipped(string Name, string Reason);
    sealed record Response(Delivered[] Delivered, Skipped[] Rejected, string? Error);

    internal static async Task<Outcome> Handle(LiveResources? host, WaylandRuntime? runtime, string runId, Operation request, CancellationToken cancel)
    {
        if (host == null || runtime == null) return new(95, "");
        Request? ask;
        try
        {
            if (string.IsNullOrEmpty(request.Base64) || request.Base64.Length > 90000) return new(22, "");
            ask = JsonSerializer.Deserialize<Request>(Convert.FromBase64String(request.Base64), Json);
        }
        catch (Exception e) when (e is FormatException or JsonException or NotSupportedException) { return new(22, ""); }
        if (ask is not { Files: { Length: >= 1 and <= MaxFiles } files } ||
            !LiveGrants.ValidId(ask.InstanceId) || !LiveGrants.ValidId(ask.RunId) ||
            !Guid.TryParseExact(ask.Lease, "N", out var lease) ||
            !ulong.TryParse(ask.Epoch, NumberStyles.None, CultureInfo.InvariantCulture, out var epoch) ||
            files.Any(p => p is null || p.Length is < 3 or > MaxPathChars || p.Any(char.IsControl))) return new(22, "");
        // The permit is bound to this machine instance, this broker run and the exact
        // presenter lease generation; a stale epoch or another machine is unauthorized.
        if (!string.Equals(ask.InstanceId, host.Machine.Id, StringComparison.Ordinal) ||
            !string.Equals(ask.RunId, runId, StringComparison.Ordinal) ||
            !runtime.AllowsDrop(lease, epoch)) return new(13, "");
        if (host.Share is not { } binding) return new(13, "");
        if (!host.SharesReady) return new(11, "");
        var share = binding.Reference;
        if (share.Mode != "rw" || host.ShareServer == null) return new(13, "");
        // Re-read the operator-approved registry: the grant must still be active and its
        // observed root identity must still match this binding, and the live 9P anchor
        // (the handle that actually serves requests) must have that same identity.
        if (!Approved(host, binding) || !AnchorMatches(host, share)) return new(13, "");

        if (!await host.Gate.WaitAsync(TimeSpan.FromSeconds(2), cancel).ConfigureAwait(false)) return new(16, "");
        try
        {
            if (!Approved(host, binding) || !AnchorMatches(host, share) || !runtime.AllowsDrop(lease, epoch)) return new(13, "");
            return await CopyAll(host, runtime, binding, lease, epoch, files, cancel).ConfigureAwait(false);
        }
        finally { host.Gate.Release(); }
    }

    static bool Approved(LiveResources host, LiveGrants.ShareBinding binding)
    {
        try
        {
            foreach (var candidate in LiveGrants.ListShares(host.Machine))
                if (candidate.Reference == binding.Reference && candidate.HostPath.Equals(binding.HostPath, StringComparison.OrdinalIgnoreCase))
                    return true;
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException or System.ComponentModel.Win32Exception or PlatformNotSupportedException)
        { return false; }
    }

    static bool AnchorMatches(LiveResources host, LiveGrants.ShareRef share)
    {
        try
        {
            var anchor = host.ShareServer!.GetAnchorIdentity();
            return string.Equals(anchor.VolumeSerial, share.RootIdentity.VolumeSerial, StringComparison.Ordinal) &&
                string.Equals(anchor.FileId, share.RootIdentity.FileId, StringComparison.Ordinal);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return false; }
    }

    static async Task<Outcome> CopyAll(LiveResources host, WaylandRuntime runtime, LiveGrants.ShareBinding binding,
        Guid lease, ulong epoch, string[] files, CancellationToken cancel)
    {
        if (!OperatingSystem.IsWindows()) return new(95, "");
        string root = SharePath(binding.HostPath);
        var delivered = new List<Delivered>();
        var rejected = new List<Skipped>();
        long total = 0;
        try
        {
            using var rootHandle = OpenRoot(root, binding.Reference.RootIdentity, out var rootVolume);
            if (rootHandle == null) return new(13, "");
            foreach (string path in files)
            {
                cancel.ThrowIfCancellationRequested();
                string name = Leaf(path);
                if (name.Length == 0) { rejected.Add(new(name, "not a local file")); continue; }
                using var source = OpenSource(path, out long length);
                if (source == null) { rejected.Add(new(name, "not a readable local file")); continue; }
                if (length > MaxFileBytes || total + length > MaxTotalBytes) { rejected.Add(new(name, "size limit")); continue; }
                if (!runtime.AllowsDrop(lease, epoch) || !AnchorMatches(host, binding.Reference)) return new(13, "");
                var copied = await CopyOne(root, rootHandle, rootVolume, source, path, name, length, cancel).ConfigureAwait(false);
                if (copied == null) { rejected.Add(new(name, "could not be written to the share")); continue; }
                total += length;
                string guest = binding.Reference.GuestPath.TrimEnd('/') + "/" + DropFolder + "/" + copied;
                delivered.Add(new(copied, guest, length));
            }
            var response = new Response(delivered.ToArray(), rejected.ToArray(), delivered.Count == 0 ? "No dropped file was accepted." : null);
            return new(0, Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(response, Json)));
        }
        catch (OperationCanceledException) { return new(5, ""); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.ComponentModel.Win32Exception or CryptographicException)
        { return new(5, ""); }
    }

    // Only the leaf name is ever used: no parent directory of the dropped file is shared,
    // mirrored or reported, and characters Windows cannot represent become '_'.
    static string Leaf(string path)
    {
        string name;
        try { name = Path.GetFileName(path); } catch (ArgumentException) { return ""; }
        if (string.IsNullOrEmpty(name)) return "";
        var text = new StringBuilder(name.Length);
        foreach (char c in name) text.Append(c < 32 || c == 127 || c is '<' or '>' or ':' or '"' or '/' or '\\' or '|' or '?' or '*' ? '_' : c);
        string cleaned = text.ToString().TrimEnd(' ', '.');
        if (cleaned.Length == 0 || cleaned is "." or "..") return "";
        if (cleaned.Length > MaxNameChars)
        {
            string extension = Path.GetExtension(cleaned);
            if (extension.Length > 16) extension = "";
            string stem = cleaned[..(MaxNameChars - extension.Length - 9)];
            cleaned = stem + "-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(cleaned)))[..8] + extension;
        }
        if (ReservedLeaf.IsMatch(cleaned.Split('.', 2)[0].TrimEnd(' '))) cleaned = "_" + cleaned;
        return cleaned;
    }

    static string Alternate(string leaf, int ordinal)
    {
        string extension = Path.GetExtension(leaf), stem = leaf[..^extension.Length];
        return stem + " (" + ordinal.ToString(CultureInfo.InvariantCulture) + ")" + extension;
    }

    static SafeFileHandle? OpenSource(string path, out long length)
    {
        length = 0;
        if (path.Length is < 3 or > MaxPathChars || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\') return null;
        var handle = CreateFileW(path, 0x8000_0000, FileShare.ReadWrite | FileShare.Delete, 0, 3, 0x0020_0000, 0);
        if (handle.IsInvalid) { handle.Dispose(); return null; }
        try
        {
            if (GetFileType(handle) != 1 || !GetBasic(handle, 0, out var basic, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeBasic>()) ||
                (basic.Attributes & (0x10 | 0x400)) != 0 || // directory or reparse point
                !GetStandard(handle, 1, out var standard, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeStandard>()) ||
                standard.Directory != 0 || standard.DeletePending != 0 || standard.EndOfFile < 0 || standard.EndOfFile > MaxFileBytes)
            { handle.Dispose(); return null; }
            length = standard.EndOfFile;
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    static SafeFileHandle? OpenRoot(string root, LiveGrants.RootIdentity identity, out ulong volume)
    {
        volume = 0;
        var handle = CreateFileW(root, 0x0010_0001, FileShare.ReadWrite | FileShare.Delete, 0, 3, 0x0220_0000, 0);
        if (handle.IsInvalid) { handle.Dispose(); return null; }
        try
        {
            if (!GetBasic(handle, 0, out var basic, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeBasic>()) ||
                (basic.Attributes & 0x10) == 0 || (basic.Attributes & 0x400) != 0 ||
                !GetFileInformationByHandleEx(handle, 18, out var id, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeId>()) ||
                id.Volume == 0 || !IdentityMatches(id, identity)) { handle.Dispose(); return null; }
            volume = id.Volume;
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    static bool IdentityMatches(NativeId id, LiveGrants.RootIdentity identity)
    {
        if (identity.VolumeSerial != id.Volume.ToString("x16", CultureInfo.InvariantCulture)) return false;
        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(bytes, id.Low);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..], id.High);
        return Convert.ToHexStringLower(bytes) == identity.FileId;
    }

    static SafeFileHandle? OpenDropDirectory(string root, ulong volume)
    {
        string directory = Path.Combine(root, DropFolder);
        if (GetFileAttributesW(directory) == 0xFFFF_FFFF && !CreateDirectoryW(directory, 0) && GetFileAttributesW(directory) == 0xFFFF_FFFF)
            return null;
        var handle = CreateFileW(directory, 0x0010_0001, FileShare.ReadWrite | FileShare.Delete, 0, 3, 0x0220_0000, 0);
        if (handle.IsInvalid) { handle.Dispose(); return null; }
        if (!GetBasic(handle, 0, out var basic, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeBasic>()) ||
            (basic.Attributes & 0x10) == 0 || (basic.Attributes & 0x400) != 0 ||
            !GetFileInformationByHandleEx(handle, 18, out var id, (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeId>()) ||
            id.Volume != volume) { handle.Dispose(); return null; }
        return handle;
    }

    static async Task<string?> CopyOne(string root, SafeFileHandle rootHandle, ulong volume, SafeFileHandle source,
        string sourcePath, string name, long length, CancellationToken cancel)
    {
        using var directory = OpenDropDirectory(root, volume);
        if (directory == null) return null;
        string folder = Path.Combine(root, DropFolder);
        string temp = Path.Combine(folder, ".chrix-drop-" + Guid.NewGuid().ToString("N") + ".part");
        try
        {
            var tempHandle = CreateFileW(temp, 0x4000_0000, FileShare.None, 0, 1, 0x0020_0080, 0);
            if (tempHandle.IsInvalid) { tempHandle.Dispose(); return null; }
            using (tempHandle)
            using (var input = new FileStream(source, FileAccess.Read, 131072, isAsync: false))
            using (var output = new FileStream(tempHandle, FileAccess.Write, 131072, isAsync: false))
            {
                await input.CopyToAsync(output, 131072, cancel).ConfigureAwait(false);
                output.Flush(flushToDisk: true);
            }
            for (int ordinal = 0; ordinal < 100; ordinal++)
            {
                string candidate = ordinal == 0 ? Path.Combine(folder, name) : Path.Combine(folder, Alternate(name, ordinal + 1));
                if (File.Exists(candidate))
                {
                    // An identical previous drop is idempotent; a different file never overwrites.
                    if (SameContent(candidate, sourcePath, length)) { File.Delete(temp); return Path.GetFileName(candidate); }
                    continue;
                }
                try { File.Move(temp, candidate); return Path.GetFileName(candidate); }
                catch (IOException) when (File.Exists(candidate)) { continue; }
            }
            File.Delete(temp);
            return null;
        }
        catch { try { File.Delete(temp); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } throw; }
    }

    static bool SameContent(string candidate, string source, long length)
    {
        try
        {
            var info = new FileInfo(candidate);
            if (info.Length != length || info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget != null) return false;
            using var a = new FileStream(candidate, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var b = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return SHA256.HashData(a).AsSpan().SequenceEqual(SHA256.HashData(b));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    static string SharePath(string raw)
    {
        if (raw.Length is < 4 or > 4096 || !char.IsAsciiLetter(raw[0]) || raw[1] != ':' || raw[2] != '\\' || raw.Any(char.IsControl))
            throw new InvalidDataException("invalid share root");
        return Path.TrimEndingDirectorySeparator(raw);
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    struct NativeId { internal ulong Volume, Low, High; }
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    struct NativeStandard { internal long AllocationSize, EndOfFile; internal uint NumberOfLinks; internal byte DeletePending, Directory; }
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    struct NativeBasic { internal long Creation, Access, Write, Change; internal uint Attributes, Reserved; }
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security, uint creation, uint flags, nint template);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out NativeId id, uint size);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    static extern bool GetStandard(SafeFileHandle handle, int infoClass, out NativeStandard info, uint size);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    static extern bool GetBasic(SafeFileHandle handle, int infoClass, out NativeBasic info, uint size);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern uint GetFileType(SafeFileHandle handle);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern uint GetFileAttributesW(string path);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CreateDirectoryW(string path, nint security);
}
