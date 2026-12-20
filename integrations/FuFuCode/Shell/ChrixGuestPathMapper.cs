using System.Text;

namespace FuFuCode.Core.Backend;

/// <summary>
/// 把 FuFuCode 的宿主路径翻译成客体绝对路径（<c>--cwd</c>/<c>PROGRAM</c>）。
/// 未配置映射或落在映射之外的宿主路径一律 fail closed，绝不猜测客体目录。
/// </summary>
internal sealed class ChrixGuestPathMapper
{
    internal const int MaxGuestPathBytes = 4095;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private readonly record struct Entry(string HostRoot, string GuestRoot);

    private readonly Entry[] _entries;

    internal ChrixGuestPathMapper(IReadOnlyList<ChrixGuestPathMapping> mappings)
    {
        var entries = new List<Entry>();
        foreach (var mapping in mappings)
        {
            ArgumentNullException.ThrowIfNull(mapping);
            if (string.IsNullOrWhiteSpace(mapping.HostRoot) || !Path.IsPathFullyQualified(mapping.HostRoot))
                throw new ArgumentException("PathMappings.HostRoot 必须是绝对宿主路径。", nameof(mappings));
            string guestRoot = NormalizeGuestRoot(mapping.GuestRoot);
            string hostRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(mapping.HostRoot));
            entries.Add(new Entry(hostRoot, guestRoot));
        }
        // 最长前缀优先，避免 C:\ws 抢走 C:\ws\sub 的映射。
        _entries = entries.OrderByDescending(e => e.HostRoot.Length).ToArray();
    }

    internal string ResolveWorkingDirectory(string? workingDirectory)
    {
        if (string.IsNullOrWhiteSpace(workingDirectory))
            throw new InvalidOperationException(
                "命令缺少工作目录（ProcessStartInfo.WorkingDirectory 为空）；chrix-guest 不会回退到宿主或客体默认目录。");
        if (workingDirectory.Contains('\0'))
            throw new ArgumentException("工作目录不能包含 NUL。");

        if (workingDirectory[0] == '/')
        {
            ValidateGuestPath(workingDirectory, "工作目录");
            return workingDirectory;
        }

        if (TryMapHostPath(workingDirectory, out var mapped)) return mapped;
        throw new InvalidOperationException(
            $"工作目录 '{workingDirectory}' 不在已配置的宿主→客体映射内（{DescribeMappings()}）；" +
            "请配置 ChrixGuestPathMapping，或传入客体绝对路径（以 / 开头）。");
    }

    internal bool TryMapHostPath(string hostPath, out string guestPath)
    {
        guestPath = "";
        if (string.IsNullOrEmpty(hostPath) || hostPath.Contains('\0') || !Path.IsPathFullyQualified(hostPath))
            return false;
        string full;
        try { full = Path.GetFullPath(hostPath); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }

        foreach (var entry in _entries)
        {
            if (!IsWithin(full, entry.HostRoot)) continue;
            string relative = Path.GetRelativePath(entry.HostRoot, full);
            if (relative == ".") { guestPath = entry.GuestRoot; return true; }
            if (OperatingSystem.IsWindows()) relative = relative.Replace('\\', '/');
            guestPath = entry.GuestRoot == "/" ? "/" + relative : entry.GuestRoot + "/" + relative;
            ValidateGuestPath(guestPath, "映射后的客体路径");
            return true;
        }
        return false;
    }

    internal string DescribeMappings()
    {
        if (_entries.Length == 0) return "未配置任何映射";
        return string.Join("，", _entries.Select(e => $"{e.HostRoot} → {e.GuestRoot}"));
    }

    internal static void ValidateGuestPath(string path, string what)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/')
            throw new ArgumentException($"{what}必须是客体绝对路径（以 / 开头）。");
        if (path.Contains('\0'))
            throw new ArgumentException($"{what}不能包含 NUL。");
        if (Utf8.GetByteCount(path) > MaxGuestPathBytes)
            throw new ArgumentException($"{what}超过 {MaxGuestPathBytes} UTF-8 字节上限。");
    }

    private static string NormalizeGuestRoot(string? guestRoot)
    {
        if (string.IsNullOrWhiteSpace(guestRoot) || guestRoot[0] != '/')
            throw new ArgumentException("PathMappings.GuestRoot 必须是客体绝对路径（以 / 开头）。", nameof(guestRoot));
        if (guestRoot.Contains('\0') || guestRoot.Contains('\\'))
            throw new ArgumentException("PathMappings.GuestRoot 不能包含 NUL 或反斜杠。", nameof(guestRoot));
        foreach (var segment in guestRoot.Split('/'))
        {
            if (segment is "." or "..")
                throw new ArgumentException("PathMappings.GuestRoot 不能包含 . 或 .. 段。", nameof(guestRoot));
        }
        string normalized = guestRoot.Length > 1 ? guestRoot.TrimEnd('/') : guestRoot;
        if (normalized.Length == 0) normalized = "/";
        ValidateGuestPath(normalized, "PathMappings.GuestRoot ");
        return normalized;
    }

    private static bool IsWithin(string path, string root)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (path.Equals(root, comparison)) return true;
        string prefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, comparison);
    }
}
