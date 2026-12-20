namespace FuFuCode.Core.Backend;

/// <summary>一条宿主目录 → 客体目录的映射；Chrix 把宿主共享目录挂在客体 <c>/mnt/&lt;slot&gt;</c>（或挂载根）。</summary>
public sealed record ChrixGuestPathMapping(string HostRoot, string GuestRoot);

/// <summary><see cref="ChrixSandboxExecutionService"/> 的配置。一个实例只绑定一个 Chrix 环境（保持环境隔离）。</summary>
public sealed record ChrixGuestExecutionOptions
{
    /// <summary>目标 Chrix 环境名（与 <c>chrix create NAME</c> 同规则：小写字母开头，[a-z0-9-]，最多 40 字符）。</summary>
    public required string Environment { get; init; }

    /// <summary>
    /// chrix 可执行文件路径；也可以是 chrix.dll（经 dotnet 宿主启动）。
    /// 为 null 时依次使用环境变量 <c>CHRIX_EXE</c> 与 <c>PATH</c> 中的 <c>chrix</c>；都找不到即 fail closed。
    /// </summary>
    public string? ChrixExecutable { get; init; }

    /// <summary>宿主工作区/程序路径到客体路径的映射（按 HostRoot 最长前缀优先）。</summary>
    public IReadOnlyList<ChrixGuestPathMapping> PathMappings { get; init; } = [];

    /// <summary>单次 <c>chrix live cancel</c> 调用的超时；超时即视为终止未确认（fail closed）。</summary>
    public TimeSpan CancelTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>取消送达后等待 exec 客户端进程退出的时间；不参与成功判定。</summary>
    public TimeSpan CancelConfirmWait { get; init; } = TimeSpan.FromSeconds(2);

    internal void Validate()
    {
        if (!ChrixEnvironmentName.IsValid(Environment))
            throw new ArgumentException(
                "Environment 必须是 1–40 位、以小写字母开头、仅含小写字母/数字/连字符的 Chrix 环境名（且不能是 Windows 保留设备名）。",
                nameof(Environment));
        if (CancelTimeout <= TimeSpan.Zero || CancelTimeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(CancelTimeout), "CancelTimeout 必须在 (0, 2min] 内。");
        if (CancelConfirmWait < TimeSpan.Zero || CancelConfirmWait > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(CancelConfirmWait), "CancelConfirmWait 必须在 [0, 1min] 内。");
        ArgumentNullException.ThrowIfNull(PathMappings);
    }
}

/// <summary>与 Chrix <c>Workspace.Name</c> 相同的环境名规则，避免把 <c>--cwd</c>/<c>--id</c> 之类的选项注入 CLI。</summary>
internal static class ChrixEnvironmentName
{
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };

    internal static bool IsValid(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 40) return false;
        if (name[0] is < 'a' or > 'z') return false;
        foreach (var c in name)
        {
            if (!((c is >= 'a' and <= 'z') || (c is >= '0' and <= '9') || c == '-')) return false;
        }
        return !Reserved.Contains(name);
    }
}
