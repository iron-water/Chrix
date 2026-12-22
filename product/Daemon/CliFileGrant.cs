// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// Boot needs to reopen its images and write the existing upper disk in place.
// The grant carries only boot operands and per-boot cache settings. Pins keep
// those files and their ancestors in place across the child process's opens.
internal sealed class CliFileGrant : IDisposable
{
    sealed record BootApproval(Dictionary<int, string> Paths, bool DisableJitCache, string? JitCacheDirectory);
    readonly BootApproval data;
    readonly Dictionary<string, (SafeFileHandle Handle, bool Directory)> pins = new(StringComparer.OrdinalIgnoreCase);
    CliApproval? approval;

    CliFileGrant(BootApproval data) => this.data = data;
    internal string[] Arguments => approval!.Arguments;
    internal bool DisableJitCache => data.DisableJitCache;
    internal string? JitCacheDirectory => data.JitCacheDirectory;
    internal string? PathAt(int index) => data.Paths.GetValueOrDefault(index);

    internal static CliFileGrant? Issue(string[] args)
    {
        if (args.Length < 6 || args[0] != "boot") return null;
        var operands = Compatibility.BootPathOperands(args).ToArray();
        var paths = operands.ToDictionary(operand => operand.Index, operand => LocalPath(Path.GetFullPath(args[operand.Index])));
        bool disableCache = Environment.GetEnvironmentVariable("CHRIX_NO_JITCACHE") == "1";
        string? cache = Environment.GetEnvironmentVariable("CHRIX_JITCACHE_DIR");
        cache = disableCache || string.IsNullOrWhiteSpace(cache) ? null : LocalPath(Path.GetFullPath(cache));
        var data = new BootApproval(paths, disableCache, cache);
        var grant = new CliFileGrant(data);
        try
        {
            grant.Pin(operands, createCache: true);
            grant.approval = CliApproval.Issue(args, paths.Keys, data);
            return grant;
        }
        catch { grant.Dispose(); throw; }
    }

    internal static CliFileGrant? Consume(string[] args, string cwd)
    {
        if (args.Length < 2 || args[0] != "boot" || !CliApproval.IsReference(args[1])) return null;
        var data = CliApproval.Consume<BootApproval>(args, 1, cwd);
        var operands = Compatibility.BootPathOperands(args).ToArray();
        if (operands.Length == 0 || data.Paths is null || data.Paths.Count != operands.Length ||
            operands.Any(operand => args[operand.Index] != args[1] || !data.Paths.ContainsKey(operand.Index)))
            throw CliApproval.Denied();
        var grant = new CliFileGrant(data);
        try
        {
            grant.Pin(operands, createCache: false);
            return grant;
        }
        catch { grant.Dispose(); throw; }
    }

    static string LocalPath(string path)
    {
        string full = Path.TrimEndingDirectorySeparator(path);
        string? root = Path.GetPathRoot(full);
        if (root is not { Length: 3 } || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\' ||
            new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new ArgumentException("boot paths require a fixed local drive");
        if (full.Length != root.Length && full[root.Length..].Split('\\').Any(part => part.Length is < 1 or > 255 ||
            part[^1] is '.' or ' ' || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
            throw new ArgumentException("boot paths require plain file and directory names");
        return full;
    }

    void Pin((int Index, bool Directory)[] operands, bool createCache)
    {
        foreach (var (index, directory) in operands) PinPath(data.Paths[index], directory);
        if (data.JitCacheDirectory is { } cache) PinPath(cache, directory: true, createCache);
    }

    void PinPath(string path, bool directory, bool create = false)
    {
        if (path is null || path != LocalPath(path)) throw CliApproval.Denied();
        var chain = new Stack<string>();
        for (string? current = path; current != null; current = Path.GetDirectoryName(current)) chain.Push(current);
        while (chain.TryPop(out string? current))
        {
            bool expectDirectory = chain.Count != 0 || directory;
            if (pins.TryGetValue(current, out var existing))
            {
                if (existing.Directory != expectDirectory) throw CliApproval.Denied();
                continue;
            }
            if (create && !Directory.Exists(current)) Directory.CreateDirectory(current);
            var handle = OpenPath(current, expectDirectory);
            pins.Add(current, (handle, expectDirectory));
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct AttributeTag { internal FileAttributes Attributes; internal uint Tag; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security,
        uint disposition, uint flags, nint template);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint GetFileType(SafeFileHandle handle);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out AttributeTag info, uint size);

    static SafeFileHandle OpenPath(string path, bool directory)
    {
        const uint readAttributes = 0x80, openExisting = 3, backupAndNoFollow = 0x02200000;
        var handle = CreateFileW(path, readAttributes, FileShare.ReadWrite, 0, openExisting, backupAndNoFollow, 0);
        if (!handle.IsInvalid && GetFileType(handle) == 1 &&
            GetFileInformationByHandleEx(handle, 9, out var info, (uint)Marshal.SizeOf<AttributeTag>()) &&
            (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == (directory ? FileAttributes.Directory : 0))
            return handle;
        handle.Dispose();
        throw new IOException($"boot requires an existing plain {(directory ? "directory" : "file")}: {path}");
    }

    public void Dispose()
    {
        approval?.Dispose();
        foreach (var pin in pins.Values) pin.Handle.Dispose();
        pins.Clear();
    }
}
